"""RED-first coverage for composite sing-box TUN adapter (no real root/netns)."""
import importlib.util
import json
import os
import io
import subprocess
import time
import threading
import contextlib
import shutil
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module
cli = load('proxy_composite_cli', 'cli.py')
priv = load('proxy_composite_priv', 'composite_privileged.py')

WG = '''[Interface]
PrivateKey = sample
Address = 10.10.0.2/32
[Peer]
PublicKey = sample
Endpoint = work.example:51820
AllowedIPs = 0.0.0.0/0
'''

class ProxyCompositionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for folder in ('wireguard', 'proxy', 'routes'):
            (self.root/folder).mkdir()
        (self.root/'wireguard'/'work.conf').write_text(WG)
        (self.root/'proxy'/'personal.json').write_text(json.dumps({
            'type':'vmess','server':'personal.example','server_port':443,
            'uuid':'test-uuid','security':'auto','tls':{'enabled':True,'server_name':'personal.example'},
            'transport':{'type':'ws','path':'/test','headers':{'Host':'personal.example'}}}))
        (self.root/'proxy'/'alternate.json').write_text(json.dumps({
            'type':'shadowsocks','server':'alternate.example','server_port':8388,
            'method':'aes-256-gcm','password':'test-password',
            '_vpn_route':{'endpoint_network':'both'}}))
        self.policy = {'version':1,'connections':{'work':'work','personal':'personal'},
            'routing':{'default':'personal','rules':[{'via':'work','destinations':['10.20.0.0/16']}]},
            'dns':{'default_servers':['8.8.8.8'],'rules':[{'via':'work','suffixes':['company.example'],'servers':['10.20.0.53']}]}}
        self.policy_file = self.root/'routes'/'combo.json'
        env = mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR':str(self.root),
             'VPN_ROUTE_SINGBOX_BIN':'/fake/sing-box'}); env.start(); self.addCleanup(env.stop)
        self.save()

    def save(self): self.policy_file.write_text(json.dumps(self.policy))
    def resolver(self, host):
        return {'work.example':'192.0.2.1','personal.example':'198.51.100.1',
                'alternate.example':'198.51.100.2'}[host]
    def compile(self):
        def adapter(src, target, resolver):
            return cli.compile_composite_proxy(src, target, resolver)
        return cli.composite_module().compile_policy(
            self.policy_file, cli.profiles(), self.root, self.resolver,
            adapters={'proxy':adapter})

    def test_wg_plus_proxy_default_is_explicit_tun_and_no_auto_routes(self):
        file, plan = self.compile()
        proxy = plan['connections']['personal']
        self.assertEqual(proxy['kind'],'proxy')
        self.assertEqual(proxy['network'],'tcp')
        self.assertEqual(proxy['allowed'],['0.0.0.0/0'])
        self.assertEqual(proxy['addresses'],['198.18.0.5/30'])
        data = json.loads(Path(proxy['config']).read_text())
        self.assertEqual(data['inbounds'][0]['interface_name'],'vrpx1')
        self.assertFalse(data['inbounds'][0]['auto_route'])
        self.assertFalse(data['inbounds'][0]['auto_redirect'])
        self.assertEqual(data['inbounds'][0]['address'],['198.18.0.5/30'])
        self.assertEqual(data['outbounds'][0]['server'],'198.51.100.1')
        self.assertEqual(data['route'],{'final':'tunnel'})
        self.assertNotIn('dns',data)
        self.assertEqual(Path(proxy['config']).stat().st_mode & 0o777,0o600)
        self.assertIn('work',plan['connections'])
        priv.validate_compiled_config_files(plan['connections'],self.root,os.getuid())
        priv.validate_proxy_runtime_config(data,proxy,'vrpx1')

    def test_proxy_split_and_two_proxy_connections(self):
        self.policy['connections'] = {'work':'alternate','personal':'personal'}
        self.policy['routing']['default']='personal'
        self.save()
        _, plan = self.compile()
        self.assertEqual([x['kind'] for x in plan['connections'].values()],['proxy','proxy'])
        self.assertNotEqual(plan['connections']['work']['addresses'],plan['connections']['personal']['addresses'])
        self.assertEqual(plan['connections']['work']['network'],'both')
        self.assertEqual(plan['connections']['work']['allowed'],['0.0.0.0/0'])

    def test_proxy_split_with_wg_default(self):
        self.policy['connections'] = {'work':'personal','personal':'work'}
        self.policy['routing']['default']='personal'
        self.save()
        _, plan = self.compile()
        self.assertEqual(plan['connections']['work']['kind'],'proxy')

    def test_awg_plus_nested_proxy_profile(self):
        (self.root/'amneziawg').mkdir()
        (self.root/'amneziawg'/'awg.conf').write_text("""[Interface]
PrivateKey = exampleprivate
Address = 10.12.0.2/32
Jc = 4
Jmin = 50
Jmax = 1000
S1 = 15
S2 = 15
H1 = 123456
H2 = 234567
H3 = 345678
H4 = 456789
[Peer]
PublicKey = examplepublic
AllowedIPs = 0.0.0.0/0
Endpoint = work.example:51820
""")
        (self.root/'proxy'/'provider').mkdir()
        (self.root/'proxy'/'personal.json').rename(self.root/'proxy'/'provider'/'personal.json')
        self.policy['connections']['work']='awg'
        self.policy['connections']['personal']='provider/personal'
        self.save()
        def awg_adapter(path, target, resolver):
            return cli.read_amneziawg(path, target.parent, resolver=resolver,
                 require_full_tunnel=False, config_name=target.name,
                 metadata_name=target.stem+'.meta.json', details=True)
        _, plan=cli.composite_module().compile_policy(self.policy_file,
            cli.profiles(), self.root, self.resolver,
            adapters={'proxy':cli.compile_composite_proxy,'amneziawg':awg_adapter})
        self.assertEqual(plan['connections']['work']['kind'],'amneziawg')
        self.assertEqual(plan['connections']['personal']['kind'],'proxy')

    def test_disallow_injected_dial_paths(self):
        path=self.root/'proxy'/'personal.json'
        base=json.loads(path.read_text())
        for field, value in [('bind_interface','eth0'),('detour','direct'),
                             ('routing_mark',10),('plugin','/bin/sh'),
                             ('netns','host')]:
            with self.subTest(field=field):
                profile=base|{field:value}; path.write_text(json.dumps(profile))
                with self.assertRaisesRegex(ValueError,'unsupported proxy option'):
                    self.compile()
        path.write_text(json.dumps(base))

    def test_fail_closed_if_user_mutates_compiled_outbound(self):
        _, plan = self.compile(); peer=plan['connections']['personal']
        data=json.loads(Path(peer['config']).read_text())
        data['inbounds'][0]['auto_route']=True
        with self.assertRaisesRegex(RuntimeError,'unsafe composite proxy'):
            priv.validate_proxy_runtime_config(data,peer,'vrpx1')
        data['inbounds'][0]['auto_route']=False
        data['outbounds'][0]['server']='9.9.9.9'
        with self.assertRaisesRegex(RuntimeError,'unsafe composite proxy'):
            priv.validate_proxy_runtime_config(data,peer,'vrpx1')

    def test_host_exception_uses_proxy_tcp_udp_transport(self):
        _, plan=self.compile()
        rules = priv.host_forward_rules(plan['connections'],'veth123','vpn-route:vo_vrabc123-u1000')
        self.assertIn('tcp',str(rules)); self.assertIn('udp',str(rules))
        self.assertNotIn('192.0.2.1 tcp',str(rules))

    def test_plugin_in_both_roles_and_two_proxy_guard(self):
        for name,host in (("personal","personal.example"),("alternate","alternate.example")):
            (self.root/"proxy"/f"{name}.json").write_text(json.dumps({
                "type":"shadowsocks","server":host,"server_port":443,
                "method":"aes-256-gcm","password":"synthetic","plugin":"v2ray-plugin",
                "plugin_opts":"tls;host=ws.example;path=/ws;mux=0"}))
        for connections in ({"work":"work","personal":"personal"},
                            {"work":"personal","personal":"work"},
                            {"work":"alternate","personal":"personal"}):
            self.policy["connections"]=connections
            self.policy["dns"]={"default_servers":[{"transport":"doh","url":"https://dns.example/dns-query","bootstrap_ip":"8.8.8.8"}],
                                "rules":[{"via":"work","suffixes":["company.example"],"servers":[
                                    {"transport":"doh","url":"https://dns.example/dns-query","bootstrap_ip":"10.20.0.53"}]}]}
            self.save()
            _,plan=self.compile()
            interfaces={}
            for index,(role,peer) in enumerate(plan["connections"].items()):
                interfaces[role]=f"vrpx{index}" if peer["kind"]=="proxy" else f"vrwg{index}"
                if peer["kind"]=="proxy":
                    data=json.loads(Path(peer["config"]).read_text())
                    priv.validate_proxy_runtime_config(data,peer,interfaces[role])
                    self.assertEqual(peer["network"],"tcp")
                    with self.assertRaises(RuntimeError):
                        priv.validate_proxy_runtime_config(data,dict(peer,network="both"),interfaces[role])
            script=priv.guard_script(interfaces,plan["connections"],"veth0","work",["10.20.0.0/16"],{})
            rules=priv.host_forward_rules(plan["connections"],"veth-host","vpn-route:fixture")
            for peer in plan["connections"].values():
                if peer["kind"]=="proxy":
                    endpoint=peer["endpoint"]
                    self.assertIn(f'{endpoint} tcp dport 443 accept',script)
                    self.assertNotIn(f'{endpoint} udp dport 443',script)
                    own=[r for r in rules if endpoint in r]
                    self.assertEqual(len(own),2)
                    self.assertTrue(all("tcp" in r and "udp" not in r for r in own))

    def test_plugin_dns_role_compatibility(self):
        source={"type":"shadowsocks","server":"personal.example","server_port":443,
                "method":"aes-256-gcm","password":"synthetic","plugin":"v2ray-plugin","plugin_opts":""}
        (self.root/"proxy"/"personal.json").write_text(json.dumps(source))
        dns=priv.dns_contract_module()
        for default_plugin in (True,False):
            self.policy["connections"]={"work":"work","personal":"personal"} if default_plugin else {"work":"personal","personal":"work"}
            plain={"default_servers":["8.8.8.8"],"rules":[{"via":"work","suffixes":["company.example"],"servers":["10.20.0.53"]}]}
            self.policy["dns"]=plain
            self.save()
            with self.assertRaisesRegex(ValueError,"Composite DNS policy requires UDP"):
                self.compile()
            role="personal" if default_plugin else "work"
            doh={"transport":"doh","url":"https://dns.example/dns-query","bootstrap_ip":"8.8.8.8" if default_plugin else "10.20.0.53"}
            if default_plugin:
                self.policy["dns"]["default_servers"]=[doh]
            else:
                self.policy["dns"]["rules"][0]["servers"]=[doh]
            self.save()
            _,plan=self.compile()
            peer=plan["connections"][role]
            captured=json.loads(Path(peer["config"]).read_text())
            priv.validate_proxy_runtime_config(captured,peer,captured["inbounds"][0]["interface_name"])
            # Root reuses the same DNS contract with captured validated data.
            dns.normalize_policy(plan["dns"],plan["connections"],plan["default"],plan["split"],plan["routes"],proxy_configs={role:captured})
            incompatible={"default_servers":["8.8.8.8"],"rules":[{"via":"work","suffixes":["company.example"],"servers":["10.20.0.53"]}]}
            with self.assertRaisesRegex(ValueError,"Composite DNS policy requires UDP"):
                dns.normalize_policy(incompatible,plan["connections"],plan["default"],plan["split"],plan["routes"],proxy_configs={role:captured})
            # Exercise the actual privileged entrypoint against a valid
            # compiled manifest modified to use incompatible plaintext DNS.
            # All OS/network calls are replaced by read-only fixture values.
            if os.getuid() != 0:
                manifest=self.root/"composite.json"
                invalid=dict(plan,dns=incompatible)
                manifest.write_text(json.dumps(invalid))
                def read_only(*args,**kwargs):
                    if args[:2]==("readlink","/proc/self/ns/net"):
                        return "net:[fixture]"
                    if args[:2]==("readlink","/proc/1/ns/net"):
                        return "net:[host]"
                    if args[1:3]==("netns","identify"):
                        return "vo_vrabcdef-u"+str(os.getuid())
                    raise AssertionError("unexpected network operation")
                env={key:"/fixture/"+key for key in ("VPN_ROUTE_IP","VPN_ROUTE_WG","VPN_ROUTE_NFT",
                       "VPN_ROUTE_NSENTER","VPN_ROUTE_DNSMASQ","VPN_ROUTE_AWG",
                       "VPN_ROUTE_AMNEZIAWG_GO","VPN_ROUTE_SINGBOX")}
                env["SUDO_UID"]=str(os.getuid())
                err=io.StringIO()
                with mock.patch.dict(os.environ,env), \
                     mock.patch.object(priv.os,"geteuid",return_value=0), \
                     mock.patch.object(priv.sys,"argv",["fixture","composite",str(manifest),"none","1","both"]), \
                     mock.patch.object(priv,"cmd",side_effect=read_only), \
                     mock.patch.object(priv.subprocess,"run") as native, \
                     contextlib.redirect_stderr(err):
                    self.assertEqual(priv.entrypoint(),1)
                    self.assertIn("unsafe DNS policy: Composite DNS policy requires UDP",err.getvalue())
                    native.assert_not_called()
            if not default_plugin:
                self.policy["dns"]["rules"]=[]
                self.save()
                self.compile()

    def test_generalized_dns_payload_network_matrix(self):
        # Test real compiler/contract and root validation for every supported
        # protocol, independently of the endpoint transport metadata.
        uuid="00000000-0000-4000-8000-000000000001"
        for kind,auth in (("vless",{"uuid":uuid}),("vmess",{"uuid":uuid,"security":"auto"}),
                          ("trojan",{"password":"synthetic","tls":{"enabled":True}}),
                          ("shadowsocks",{"method":"aes-256-gcm","password":"synthetic"})):
            for network in (None,[], "tcp",["tcp"],"udp",["udp"],["tcp","udp"],["udp","tcp"]):
                source={"type":kind,"server":"personal.example","server_port":443,**auth}
                if network is not None:
                    source["network"]=network
                (self.root/"proxy"/"personal.json").write_text(json.dumps(source))
                allowed={"tcp","udp"} if not network else {network} if isinstance(network,str) else set(network)
                for role in ("personal","work"):
                    self.policy["connections"]={"work":"work","personal":"personal"} if role=="personal" else {"work":"personal","personal":"work"}
                    address="8.8.8.8" if role=="personal" else "10.20.0.53"
                    doh={"transport":"doh","url":"https://dns.example/dns-query","bootstrap_ip":address}
                    for entry,required in ((address,"udp"),(doh,"tcp")):
                        with self.subTest(kind=kind,network=network,role=role,required=required):
                            self.policy["dns"]={"default_servers":["8.8.8.8"],"rules":[{"via":"work","suffixes":["company.example"],"servers":["10.20.0.53"]}]}
                            if role=="personal":
                                self.policy["dns"]["default_servers"]=[entry]
                            else:
                                self.policy["dns"]["rules"][0]["servers"]=[entry]
                            self.save()
                            if required not in allowed:
                                with self.assertRaisesRegex(ValueError,"Composite DNS policy requires "+required.upper()):
                                    self.compile()
                                continue
                            _,plan=self.compile()
                            peer=plan["connections"][role]
                            captured=json.loads(Path(peer["config"]).read_text())
                            priv.validate_proxy_runtime_config(captured,peer,captured["inbounds"][0]["interface_name"])
                            dns=priv.dns_contract_module()
                            dns.normalize_policy(plan["dns"],plan["connections"],plan["default"],plan["split"],plan["routes"],proxy_configs={role:captured})
                            if len(allowed)==1:
                                # Change only DNS; independently validate the
                                # tampered manifest on the actual root entrypoint.
                                invalid=json.loads(json.dumps(plan))
                                incompatible=address if required=="tcp" else doh
                                if role=="personal":
                                    invalid["dns"]["default_servers"]=[incompatible]
                                else:
                                    invalid["dns"]["rules"][0]["servers"]=[incompatible]
                                expected="UDP" if required=="tcp" else "TCP"
                                with self.assertRaisesRegex(ValueError,"Composite DNS policy requires "+expected):
                                    dns.normalize_policy(invalid["dns"],plan["connections"],plan["default"],plan["split"],plan["routes"],proxy_configs={role:captured})
                                if kind=="vless" and isinstance(network,str) and os.getuid()!=0:
                                    manifest=self.root/"composite.json"
                                    manifest.write_text(json.dumps(invalid))
                                    def read_only(*args,**kwargs):
                                        if args[:2]==("readlink","/proc/self/ns/net"):
                                            return "net:[fixture]"
                                        if args[:2]==("readlink","/proc/1/ns/net"):
                                            return "net:[host]"
                                        if args[1:3]==("netns","identify"):
                                            return "vo_vrabcdef-u"+str(os.getuid())
                                        raise AssertionError("unexpected network operation")
                                    env={key:"/fixture/"+key for key in ("VPN_ROUTE_IP","VPN_ROUTE_WG","VPN_ROUTE_NFT","VPN_ROUTE_NSENTER","VPN_ROUTE_DNSMASQ","VPN_ROUTE_AWG","VPN_ROUTE_AMNEZIAWG_GO","VPN_ROUTE_SINGBOX")}
                                    env["SUDO_UID"]=str(os.getuid())
                                    with mock.patch.dict(os.environ,env), \
                                         mock.patch.object(priv.os,"geteuid",return_value=0), \
                                         mock.patch.object(priv.sys,"argv",["fixture","composite",str(manifest),"none","1","both"]), \
                                         mock.patch.object(priv,"cmd",side_effect=read_only), \
                                         mock.patch.object(priv.subprocess,"run") as native, \
                                         contextlib.redirect_stderr(io.StringIO()) as err:
                                        self.assertEqual(priv.entrypoint(),1)
                                        self.assertIn("unsafe DNS policy: Composite DNS policy requires "+expected,err.getvalue())
                                        native.assert_not_called()
                # A split proxy with no assigned DNS upstream is not restricted.
                self.policy["dns"]["rules"]=[]
                self.save()
                self.compile()
        # QUIC is UDP endpoint transport, but may carry TCP payload.
        source={"type":"vmess","server":"personal.example","server_port":443,"uuid":uuid,
                "security":"auto","network":"tcp","tls":{"enabled":True},"transport":{"type":"quic"}}
        (self.root/"proxy"/"personal.json").write_text(json.dumps(source))
        self.policy["connections"]={"work":"work","personal":"personal"}
        self.policy["dns"]={"default_servers":[{"transport":"doh","url":"https://dns.example/dns-query","bootstrap_ip":"8.8.8.8"}],"rules":[]}
        self.save()
        _,plan=self.compile()
        self.assertEqual(plan["connections"]["personal"]["network"],"udp")

    def test_proxy_death_fails_session(self):
        dead=mock.Mock(); dead.poll.return_value=1
        with self.assertRaisesRegex(RuntimeError,'sing-box process exited'):
            priv.assert_backends_alive([dead],[])

    def test_quic_udp_guard_and_host_forwarding(self):
        contract = load("quic_contract","proxy_composite_contract.py")
        source = {"type":"vmess","server":"personal.example","server_port":443,
                  "uuid":"11111111-1111-4111-8111-111111111111","security":"auto",
                  "tls":{"enabled":True},"transport":{"type":"quic"}}
        (self.root/"proxy"/"personal.json").write_text(json.dumps(source))
        _, plan = self.compile()
        peer = plan["connections"]["personal"]
        self.assertEqual(peer["network"],"udp")
        compiled = json.loads(Path(peer["config"]).read_text())
        priv.validate_proxy_runtime_config(compiled,peer,"vrpx1")
        with self.assertRaises(RuntimeError):
            priv.validate_proxy_runtime_config(compiled,dict(peer,network="tcp"),"vrpx1")
        script = priv.guard_script({"personal":"vrpx1","work":"vrwg0"},plan["connections"],
                                   "veth0","work",["10.20.0.0/16"],{})
        self.assertIn('oifname "veth0" ip daddr 198.51.100.1 udp dport 443 accept',script)
        self.assertNotIn("198.51.100.1 tcp dport 443",script)
        rules = priv.host_forward_rules(plan["connections"],"veth-host","vpn-route:fixture")
        proxy_rules = [rule for rule in rules if "198.51.100.1" in rule]
        self.assertEqual(len(proxy_rules),2)
        self.assertTrue(all("udp" in rule and "tcp" not in rule for rule in proxy_rules))
        self.assertTrue(all("vpn-route:fixture" in " ".join(rule) for rule in proxy_rules))

    def test_real_composite_error_entrypoint_reaches_guardian_and_cli(self):
        runtime = self.root/"runtime"
        runtime.mkdir(mode=0o700)
        helper = self.root/"fake-helper"
        # Run the real composite adapter and error entrypoint, mock only the
        # native schema process. No sudo/netns/firewall actions.
        helper.write_text("#!"+sys.executable+"\n"+'''
import importlib.util, json, sys, subprocess
from pathlib import Path
from unittest import mock
spec = importlib.util.spec_from_file_location("priv", '''+repr(str(ROOT/"composite_privileged.py"))+''')
priv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(priv)
def main():
    plan = json.loads(Path(sys.argv[2]).read_text())
    peer = plan["connections"]["personal"]
    captured = json.loads(Path(peer["config"]).read_text())
    with mock.patch.object(priv.subprocess,"run",return_value=subprocess.CompletedProcess([],1,"","native-secret-sentinel")):
        priv.start_proxy(peer,"vrpx1","veth0","/ip","/sing-box",[],[],captured=captured, readers=[])
priv.main = main
sys.exit(priv.entrypoint())
''')
        helper.chmod(0o700)
        sudo = self.root/"fake-sudo"
        sudo.write_text("#!"+shutil.which("bash")+"\nshift\nexec \"$@\"\n")
        sudo.chmod(0o700)
        guardian = self.root/"guardian"
        guardian.write_text("#!"+shutil.which("bash")+"\n"+
                            (ROOT/"session.sh").read_text().replace("/run/wrappers/bin/sudo",str(sudo)))
        guardian.chmod(0o700)
        vopono = self.root/"fake-vopono"
        vopono.write_text("#!"+sys.executable+"\nimport os,shlex,sys\nargs=shlex.split(sys.argv[-1])\nos.execv(args[0],args)\n")
        vopono.chmod(0o700)
        with mock.patch.dict(os.environ,{"XDG_RUNTIME_DIR":str(runtime),
                "VPN_ROUTE_SESSION_BIN":str(guardian),"VPN_ROUTE_VOPONO_BIN":str(vopono),
                "VPN_ROUTE_PRIVILEGED_BIN":str(helper),"VPN_ROUTE_PROBE_URL":""}), \
             mock.patch.object(cli,"resolve_ipv4",side_effect=self.resolver):
            with self.assertRaisesRegex(ValueError,"sing-box rejected composite TUN config") as caught:
                with cli.tunnel_session("combo","composite",self.policy_file,os.getpid()):
                    self.fail("failed backend must not publish readiness")
            self.assertNotIn("native-secret-sentinel",str(caught.exception))


class RuntimeProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        outbound = {'type':'vless','tag':'tunnel','server':'198.51.100.31',
                    'server_port':443,'uuid':'test-uuid',
                    'tls':{'enabled':True,'server_name':'example.org'}}
        contract = load('runtime_proxy_contract_test', 'proxy_composite_contract.py')
        config, _, address = contract.tunnel_config(outbound,0)
        self.config = self.root/'px-0.json'; self.config.write_text(json.dumps(config))
        self.peer = {'kind':'proxy','config':str(self.config),'endpoint':'198.51.100.31',
                     'port':443,'network':'tcp','addresses':[address],
                     'allowed':['0.0.0.0/0'],'mtu':1500,'dns':[]}

    def test_runtime_is_sealed_and_pins_wan_for_dial(self):
        if not hasattr(os, 'memfd_create'):
            self.skipTest('Linux memfd unavailable')
        calls=[]
        def fake_run(args, **kwargs):
            self.assertEqual(args[:3],['/sing-box','check','-c'])
            self.assertIn('pass_fds',kwargs)
            fd=kwargs['pass_fds'][0]
            with open(f'/proc/self/fd/{fd}') as f:
                data=json.load(f)
            self.assertEqual(data['route']['default_interface'],'veth0')
            self.assertNotIn('auto_detect_interface',data['route'])
            self.assertEqual(data['outbounds'][0]['server'],'198.51.100.31')
            self.assertFalse(data['inbounds'][0]['auto_route'])
            calls.append(('check',data))
            return __import__('subprocess').CompletedProcess(args,0,'','')
        def fake_popen(args, **kwargs):
            self.assertEqual(args[:4], ['/sing-box','--disable-color','run','-c'])
            self.assertEqual(len(kwargs['pass_fds']),1)
            calls.append(('run',None))
            proc=mock.Mock();proc.poll.return_value=None
            proc.stdout=io.BytesIO(b'+0000 2026-12-05 10:00:00 INFO sing-box started (0.03s)\n')
            return proc
        def fake_cmd(*args, **kwargs):
            self.assertEqual(args,('/ip','link','show','dev','vrpx0'))
            return __import__('types').SimpleNamespace(returncode=0)
        created=[];processes=[]
        with mock.patch.object(priv.subprocess,'run',side_effect=fake_run), \
             mock.patch.object(priv.subprocess,'Popen',side_effect=fake_popen), \
             mock.patch.object(priv,'cmd',side_effect=fake_cmd):
            priv.start_proxy(self.peer,'vrpx0','veth0','/ip','/sing-box',created,processes, captured=json.loads(self.config.read_text()), readers=[])
        self.assertEqual([step[0] for step in calls], ['check','run'])
        self.assertEqual(created,['vrpx0']);self.assertEqual(len(processes),1)

    def test_proxy_waits_for_each_native_event_and_drains_output(self):
        # The fake binary performs no networking. Its startup and output are
        # real process/pipe operations; TUN existence is a controlled mock.
        binary = self.root/"sing-box"
        binary.write_text("#!"+sys.executable+"\n"+'''
import json, os, sys, time
from pathlib import Path
if sys.argv[1]=="check": sys.exit(0)
config=json.loads(Path(sys.argv[-1]).read_text())
iface=config["inbounds"][0]["interface_name"]
root=Path(os.environ["FIXTURE_ROOT"])
(root/(iface+"-running")).touch()
while not (root/(iface+"-release")).exists(): time.sleep(.01)
if (root/(iface+"-fail")).exists(): sys.exit(1)
print("+0000 2026-12-05 10:00:00 INFO sing-box started (0.03s)",flush=True)
for _ in range(512): print("private-sentinel"*200,flush=True)
(root/(iface+"-drained")).touch()
while True: time.sleep(.02)
''')
        binary.chmod(0o700)
        contract = load("event_contract","proxy_composite_contract.py")
        first = json.loads(self.config.read_text())
        second, _, address = contract.tunnel_config(first["outbounds"][0],1)
        second_peer = dict(self.peer,addresses=[address])
        procs=[]; readers=[]; created=[]; completed=[]; errors=[]
        def start_both():
            try:
                priv.start_proxy(self.peer,"vrpx0","veth0","/ip",str(binary),
                                 created,procs,captured=first,readers=readers)
                completed.append("first")
                priv.start_proxy(second_peer,"vrpx1","veth0","/ip",str(binary),
                                 created,procs,captured=second,readers=readers)
                completed.append("second")
            except BaseException as exc:
                errors.append(exc)
        def wait_file(name):
            deadline=time.monotonic()+4
            while not (self.root/name).exists() and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertTrue((self.root/name).exists(),name)
        with mock.patch.dict(os.environ,FIXTURE_ROOT=str(self.root)), \
             mock.patch.object(priv,"cmd",return_value=subprocess.CompletedProcess([],0)), \
             contextlib.redirect_stderr(io.StringIO()) as err:
            worker=threading.Thread(target=start_both,daemon=True)
            worker.start()
            try:
                wait_file("vrpx0-running")
                self.assertEqual(completed,[])
                (self.root/"vrpx0-release").touch()
                wait_file("vrpx1-running")
                wait_file("vrpx0-drained")
                self.assertEqual(completed,["first"])
                (self.root/"vrpx1-release").touch()
                worker.join(4)
                self.assertEqual(completed,["first","second"])
                wait_file("vrpx1-drained")
                self.assertEqual(errors,[])
                self.assertNotIn("private-sentinel",err.getvalue())
            finally:
                for iface in ("vrpx0","vrpx1"):
                    (self.root/(iface+"-release")).touch()
                worker.join(12)
                for proc in procs:
                    if proc.poll() is None:
                        proc.terminate()
                    proc.wait(timeout=3)
                for reader in readers:
                    reader.join(timeout=3)
                    self.assertFalse(reader.is_alive())

    def test_proxy_rejects_missing_event_or_interface_and_dead_process(self):
        # Real scanner, bounded mocked startup polling. All native effects
        # remain synthetic; readiness must not rely on either half alone.
        event=b"+0000 2026-12-05 10:00:00 INFO sing-box started (0.03s)\n"
        for output, interface, dead, reason in (
                (b"secret-sentinel\n",True,False,"timed out"),
                (event,False,False,"timed out"),
                (event,True,True,"exited before TUN initialization")):
            with self.subTest(output=bool(output==event),interface=interface,dead=dead):
                proc=mock.Mock()
                proc.poll.return_value=1 if dead else None
                proc.stdout=io.BytesIO(output)
                readers=[]
                with mock.patch.object(priv.subprocess,"run",return_value=subprocess.CompletedProcess([],0)), \
                     mock.patch.object(priv.subprocess,"Popen",return_value=proc), \
                     mock.patch.object(priv,"cmd",return_value=subprocess.CompletedProcess([],0 if interface else 1)), \
                     mock.patch.object(priv.time,"sleep"), \
                     self.assertRaisesRegex(RuntimeError,reason):
                    priv.start_proxy(self.peer,"vrpx0","veth0","/ip","/sing-box",[],[],
                                     captured=json.loads(self.config.read_text()),readers=readers)
                for reader in readers:
                    reader.join(timeout=2)

    def test_composite_cleanup_continues_after_marker_drop_wan_and_child_errors(self):
        for marker, drop, wan, child in ((False,False,False,False),(False,True,False,False),
                                        (False,True,True,False),(True,True,True,True)):
            with self.subTest(marker=marker,drop=drop,wan=wan,child=child):
                calls=[]
                def run(*args,**kwargs):
                    calls.append("revoke")
                    if marker: raise OSError("private-sentinel")
                    return subprocess.CompletedProcess([],0)
                def command(*args,**kwargs):
                    if args[0]=="nft":
                        calls.append("drop")
                        if drop: raise subprocess.CalledProcessError(1,args)
                    elif args[1:3]==("link","set"):
                        calls.append("wan-down")
                        if wan: raise OSError("private-sentinel")
                    else:
                        calls.append("interface")
                    return subprocess.CompletedProcess([],0)
                def host(*args,**kwargs):
                    if "list" in args:
                        return json.dumps({"nftables":[{"rule":{"comment":"vpn-route:fixture:out","handle":1}},
                                                       {"rule":{"comment":"vpn-route:other:out","handle":2}},
                                                       {"rule":{"comment":"vpn-route:fixture:back","handle":3}}]})
                    calls.append("forward-"+args[-1])
                    if child and args[-1]=="1": raise OSError("private-sentinel")
                proc=mock.Mock()
                proc.poll.return_value=None
                def terminate():
                    calls.append("child")
                    if child: raise OSError("private-sentinel")
                proc.terminate.side_effect=terminate
                with mock.patch.object(priv.subprocess,"run",side_effect=run), \
                     mock.patch.object(priv,"cmd",side_effect=command), \
                     contextlib.redirect_stderr(io.StringIO()) as err:
                    args=(["setpriv"],self.root/"helper-ready",True,"nft","ip","veth0",
                          host,"vpn-route:fixture",["vrpx0"],[proc],[])
                    if marker or drop and wan or child:
                        with self.assertRaisesRegex(RuntimeError,"cleanup incomplete"):
                            priv.cleanup_runtime(*args)
                    else:
                        priv.cleanup_runtime(*args)
                # If the first WAN-down attempt itself fails, teardown
                # continues to host revocation; a second invocation cannot
                # be guaranteed. When it succeeds the expected two link
                # operations (owned TUN then WAN) remain observable.
                self.assertEqual(calls,["revoke","drop"]+
                                 (["wan-down", "wan-down"] if drop and not wan else
                                  ["wan-down"] if drop else [])+
                                 ["forward-1","forward-3","child","interface","interface"])
                self.assertEqual("namespace egress closure unconfirmed" in err.getvalue(),drop and wan)
                self.assertNotIn("private-sentinel",err.getvalue())

    def test_reader_partial_initialization_and_cleanup(self):
        for mode in ("not-started","start-failed","finished","timeout","reader-error-interface-error"):
            with self.subTest(mode=mode):
                calls=[]
                created=[]; processes=[]; readers=[]
                proc=mock.Mock()
                proc.poll.return_value=None
                proc.stdout=io.BytesIO(b"private-sentinel")
                proc.terminate.side_effect=lambda:calls.append("backend")
                if mode=="start-failed":
                    def fail_start(reader):
                        # Native backend could have created TUN already.
                        self.assertEqual(created,["vrpx0"])
                        self.assertEqual(processes,[proc])
                        self.assertEqual(readers,[reader])
                        raise RuntimeError("private-sentinel")
                    with mock.patch.object(priv.subprocess,"run",return_value=subprocess.CompletedProcess([],0)), \
                         mock.patch.object(priv.subprocess,"Popen",return_value=proc), \
                         mock.patch.object(priv.threading.Thread,"start",fail_start), \
                         self.assertRaisesRegex(RuntimeError,"backend output reader startup failed") as caught:
                        priv.start_proxy(self.peer,"vrpx0","veth0","ip","singbox",created,processes,
                                         captured=json.loads(self.config.read_text()),readers=readers)
                    self.assertNotIn("private-sentinel",str(caught.exception))
                else:
                    created.append("vrpx0"); processes.append(proc)
                    if mode in ("not-started","reader-error-interface-error"):
                        readers.append(threading.Thread(target=lambda:None))
                    elif mode=="finished":
                        reader=threading.Thread(target=lambda:None)
                        reader.start(); reader.join()
                        readers.append(reader)
                    else:
                        reader=mock.Mock()
                        reader.is_alive.return_value=True
                        readers.append(reader)
                for reader in readers:
                    original=reader.join
                    def join(*args,original=original,**kwargs):
                        calls.append("reader")
                        return original(*args,**kwargs)
                    reader.join=join
                second=mock.Mock()
                second.join.side_effect=lambda **kw:calls.append("reader2")
                second.is_alive.return_value=False
                readers.append(second)
                def command(*args,**kwargs):
                    if args[0]=="nft":
                        calls.append("drop")
                    elif args[1:3]==("link","show"):
                        calls.append("interface-show")
                    elif args[1:3]==("link","del"):
                        calls.append("interface-delete")
                        if mode=="reader-error-interface-error":
                            raise OSError("private-sentinel")
                    return subprocess.CompletedProcess([],0)
                def host(*args,**kwargs):
                    if "list" in args:
                        return json.dumps({"nftables":[{"rule":{"comment":"vpn-route:fixture:out","handle":1}}]})
                    calls.append("forward")
                def revoke(*args,**kwargs):
                    calls.append("revoke")
                    return subprocess.CompletedProcess([],0)
                with mock.patch.object(priv.subprocess,"run",side_effect=revoke), \
                     mock.patch.object(priv,"cmd",side_effect=command), \
                     contextlib.redirect_stderr(io.StringIO()) as err:
                    args=(["setpriv"],self.root/"ready",True,"nft","ip","veth0",host,"vpn-route:fixture",created,processes,readers)
                    if mode=="finished":
                        priv.cleanup_runtime(*args)
                    else:
                        with self.assertRaisesRegex(RuntimeError,"runtime cleanup incomplete"):
                            priv.cleanup_runtime(*args)
                self.assertEqual(calls,["revoke","drop","forward","backend","reader","reader2","interface-show","interface-delete"])
                self.assertEqual("backend output cleanup incomplete" in err.getvalue(),mode!="finished")
                self.assertEqual("interface cleanup failed" in err.getvalue(),mode=="reader-error-interface-error")
                self.assertNotIn("private-sentinel",err.getvalue())
                proc.stdout.close()

    def test_invalid_upstream_never_runs_process(self):
        config=json.loads(self.config.read_text())
        config['outbounds'][0]['bind_interface']='lo'
        self.config.write_text(json.dumps(config))
        with mock.patch.object(priv.subprocess,'Popen') as popen:
            with self.assertRaisesRegex(RuntimeError,'unsafe composite proxy'):
                priv.start_proxy(self.peer,'vrpx0','veth0','/ip','/sing-box',[],[], captured=json.loads(self.config.read_text()), readers=[])
            popen.assert_not_called()

    def test_proxy_guard_accepts_only_local_dnat_without_public_wan_fallback(self):
        # The standalone sing-box backend has this exception.  The composite
        # backend also needs it when the system TUN stack DNATs to loopback.
        script = priv.guard_script({'personal':'vrpx1','work':'vrwg0'},
            {'personal':self.peer, 'work':{'kind':'wireguard',
             'endpoint':'203.0.113.14', 'port':51820,'network':'udp'}},
            'veth0','work',['10.20.0.0/16'],{})
        self.assertIn('ip daddr 127.0.0.1 ct status dnat counter accept',script)
        self.assertNotIn('oifname "veth0" accept',script)
        self.assertIn('oifname "veth0" ip daddr 198.51.100.31 tcp dport 443 accept',script)
        self.assertIn('oifname "vrpx1" accept',script)
        self.assertIn('oifname "vrwg0" drop',script)

    def test_peer_without_proxy_keeps_strict_firewall_without_dnat_exception(self):
        script = priv.guard_script({'work':'vrwg0','personal':'vrwg1'},
            {'work':{'kind':'wireguard','endpoint':'203.0.113.14','port':51820,'network':'udp'},
             'personal':{'kind':'wireguard','endpoint':'203.0.113.15','port':51820,'network':'udp'}},
            'veth0','work',['10.20.0.0/16'],{})
        self.assertNotIn('ct status dnat',script)

    def test_native_plugin_privileged_contract(self):
        contract = load("plugin_contract", "proxy_composite_contract.py")
        source = {"type":"shadowsocks","server":"edge.example","server_port":443,
                  "method":"aes-256-gcm","password":"synthetic","plugin":"v2ray-plugin",
                  "plugin_opts":"tls;host=ws.example;path=/ws;mux=0"}
        outbound, ip, port, network = contract.prepare_outbound(source,lambda _: "192.0.2.1")
        self.assertEqual((ip,port,network),("192.0.2.1",443,"tcp"))
        self.assertEqual(outbound["network"],"tcp")
        self.assertIn("host=ws.example",outbound["plugin_opts"])
        conf=contract.standalone_config(outbound)
        self.assertEqual(contract.validate_standalone_config(conf,ip,port,network),conf)
        for bad in ({"plugin":"/bin/sh"},{"plugin":"obfs-local"},
                    {"plugin_opts":"tls;host=ws.example;cert=/etc/passwd"},
                    {"plugin_opts":"tls;host=ws.example;insecure"},
                    {"plugin_opts":"host=ws.example;host=other"},
                    {"plugin_opts":"host=ws.example\\;tls"},
                    {"plugin_opts":"server"},{"plugin_opts":"tls"},
                    {"plugin_opts":{}},{"network":"udp"},{"network":["tcp","udp"]},
                    {"udp_over_tcp":True},{"multiplex":{"enabled":True}},
                    {"_vpn_route":{"endpoint_network":"both"}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                contract.prepare_outbound(dict(source,**bad),lambda _:ip)
        with self.assertRaises(ValueError):
            contract.validate_standalone_config(conf,ip,port,"both")
        for changed in (dict(outbound,network="udp"),dict(outbound,plugin_opts="cert=/etc/passwd"),
                        dict(outbound,plugin="obfs-local"),dict(outbound,type="trojan"),
                        {k:v for k,v in outbound.items() if k!="plugin"}):
            with self.assertRaises(ValueError):
                contract.validate_outbound(changed)
        for index in (0,1):
            config,iface,address=contract.tunnel_config(outbound,index)
            peer={"kind":"proxy","endpoint":ip,"port":port,"network":network,
                  "addresses":[address],"mtu":1500,"allowed":["0.0.0.0/0"]}
            priv.validate_proxy_runtime_config(config,peer,iface)

    def test_proxy_hostnames_survive_endpoint_ip_pinning(self):
        contract = load('proxy_host_authority_contract', 'proxy_composite_contract.py')
        resolver = lambda _: '198.51.100.31'
        original = {'type':'vmess','server':'server.example','server_port':443,
                    'uuid':'test-uuid','tls':{'enabled':True},
                    'transport':{'type':'ws','path':'/tunnel'}}
        result, ip, port, network = contract.prepare_outbound(original,resolver)
        self.assertEqual(ip,'198.51.100.31')
        self.assertEqual(result['server'], '198.51.100.31')
        self.assertEqual(result['tls']['server_name'], 'server.example')
        self.assertEqual(result['transport']['headers']['Host'], 'server.example')
        self.assertNotIn('server_name', original['tls'])
        # Explicit SNI and HTTP Host in a provider config always take priority.
        original['tls']['server_name']='edge.example'
        original['transport']['headers']={'host':'cdn.example'}
        result, *_ = contract.prepare_outbound(original,resolver)
        self.assertEqual(result['tls']['server_name'],'edge.example')
        self.assertEqual(result['transport']['headers'],{'host':'cdn.example'})

    def test_proxy_other_http_transports_preserve_original_authority(self):
        contract = load('proxy_http_host_contract', 'proxy_composite_contract.py')
        for transport, field in [('http','host'),('httpupgrade','host')]:
            original = {'type':'trojan','server':'edge.example','server_port':443,
                        'password':'secret', 'tls':{'enabled':True},
                        'transport':{'type':transport,'path':'/'}}
            compiled, *_=contract.prepare_outbound(original, lambda _: '198.51.100.31')
            self.assertEqual(compiled['transport'][field],
                             ['edge.example'] if transport=='http' else 'edge.example')
            contract.validate_outbound(compiled)

    def test_tcp_endpoint_never_granted_udp_exception(self):
        script=priv.guard_script({'p':'vrpx0','w':'vrwg1'},
            {'p':self.peer,'w':{'endpoint':'203.0.113.1','port':51820,'network':'udp'}},
            'veth0','w',['10.20.0.0/16'],{})
        self.assertIn('ip daddr 198.51.100.31 tcp dport 443 accept',script)
        self.assertNotIn('ip daddr 198.51.100.31 udp dport 443',script)
        self.assertIn('ip daddr 203.0.113.1 udp dport 51820 accept',script)

    def test_manifest_checks_proxy_kind_and_backend_binding(self):
        second = self.root/'wg-1.conf'; second.write_text('test')
        for file in (self.config, second): file.chmod(0o600)
        connections={'default':self.peer, 'split':{'kind':'wireguard','config':str(second)}}
        priv.validate_compiled_config_files(connections,self.root,os.getuid())
        connections['split']['config'] = str(self.config)
        with self.assertRaises(RuntimeError):
            priv.validate_compiled_config_files(connections,self.root,os.getuid())

if __name__ == "__main__":
    unittest.main()

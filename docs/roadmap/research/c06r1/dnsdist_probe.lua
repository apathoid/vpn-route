-- Research only. Publication experiment, not a production DNS classifier.
setLocal('127.0.0.1:' .. os.getenv('C06_FRONTEND'))
setACL({'127.0.0.1/32'})
newServer({address='127.0.0.1:' .. os.getenv('C06_UPSTREAM')}):setUp()
local suffix = newDNSName('match.test.')
local registrarPath = os.getenv('C06_REGISTRAR')
local registrar = newNetworkEndpoint(registrarPath)
assert(registrar:isValid(), 'registrar unavailable')
-- Global reference intentionally retains the native listener across GC.
c06Listener = newNetworkListener()
local sequence = 0
local function event(kind, id, detail)
  print('C06 ' .. kind .. ' ' .. tostring(id) .. ' ' .. tostring(detail or ''))
end
local function u16(n)
  return string.char(math.floor(n / 256), n % 256)
end
local function take(id)
  local ok, obj = pcall(getAsynchronousObject, math.floor(id / 65536), id % 65536)
  if not ok then event('STALE_ACK', id, obj); return nil end
  return obj
end
local function resume(obj, id)
  assert(obj:resume(), 'native resume failed for ' .. id)
end
local function receive(_, message, from)
  local ok, err = pcall(function()
    -- Path filtering is supplemental, not peer authentication. The harness
    -- uses one trusted UID and a private directory; production is unresolved.
    if from ~= registrarPath then event('BAD_ACK', '-', 'peer path'); return end
    local digits, verdict, wire = message:match('^(%d%d%d%d%d%d%d%d%d%d):([A-Z]+):(.*)$')
    if not digits or (verdict ~= 'ACK' and verdict ~= 'NACK') then
      event('BAD_ACK', '-', 'format'); return
    end
    local id = tonumber(digits)
    if id < 1 or id > sequence then event('STALE_ACK', id, 'unknown'); return end
    local obj = take(id)
    if not obj then return end
    -- getDQ is the upstream-tested binding for the held packet. Native take
    -- removes it atomically; there is no second pending response map.
    local dq = obj:getDQ()
    if dq:getTag('c06-original') ~= wire then
      event('BAD_ACK', id, 'wire mismatch')
      resume(obj, id) -- consumed object remains sanitized
      return
    end
    event(verdict == 'ACK' and 'ACK_RECEIVED' or 'NACK_RECEIVED', id)
    if verdict == 'ACK' then
      dq:setContent(wire)
      event('RESPONSE_RESTORED', id)
    end
    resume(obj, id)
  end)
  if not ok then event('CALLBACK_FAILED', '-', err) end
end
assert(c06Listener:addUnixListeningEndpoint(os.getenv('C06_REPLY'), 0, receive))
c06Listener:start()

local function hold(dr)
  if not dr.qname:isPartOf(suffix) then return DNSResponseAction.Allow end
  local name = dr.qname:toString()
  if name:match('^callback%-before%.') then error('synthetic before suspend') end
  if name:match('^gc%.') then collectgarbage('collect'); event('GC_DONE', '-') end
  local wire = dr:getContent()
  if #wire < 12 or sequence >= 4294967295 then return DNSResponseAction.Drop end
  local overlay = newDNSPacketOverlay(wire)
  -- Only empty-answer/authority/additional TC (except OPT) can be returned
  -- for retry. This is a synthetic TC fixture, not general TC policy.
  if math.floor(wire:byte(3) / 2) % 2 == 1 then
    if overlay:getRecordsCountInSection(1) ~= 0 or overlay:getRecordsCountInSection(2) ~= 0 then
      return DNSResponseAction.Drop
    end
    for i = 0, overlay:getRecordsCountInSection(3) - 1 do
      if overlay:getRecord(i).type ~= 41 then return DNSResponseAction.Drop end
    end
    return DNSResponseAction.Allow
  end
  -- Observe native A extraction only. CNAME publication tests use the
  -- synthetic registrar, not a claimed native CNAME classifier.
  for i = 0, overlay:getRecordsCountInSection(1) - 1 do
    local rr = overlay:getRecord(i)
    if rr.type == 1 then
      assert(rr.class == 1 and rr.contentLength == 4 and rr.contentOffset + 4 <= #wire)
      local a, b, c, d = wire:byte(rr.contentOffset + 1, rr.contentOffset + 4)
      event('OVERLAY_A', '-', rr.name:toString() .. ' ' .. table.concat({a,b,c,d}, '.'))
    elseif rr.type == 5 then
      event('CLASSIFIER_LIMITATION', '-', 'CNAME RDATA requires compressed-name decoder')
    end
  end
  sequence = sequence + 1
  local id = sequence
  -- 2.0.10 exposes header-only response rcode mutation, not native clear-all
  -- before suspend. Reuse native question encoding; no RR/decompression code.
  local fallback = wire:sub(1,2) .. string.char(128 + wire:byte(3) % 2, 0)
    .. u16(1) .. u16(0) .. u16(0) .. u16(0)
    .. dr.qname:toDNSString() .. u16(dr.qtype) .. u16(dr.qclass)
  dr:setTag('c06-original', wire)
  dr:setContent(fallback)
  dr.rcode = 2
  if not dr:suspend(math.floor(id / 65536), id % 65536, 1500) then
    return DNSResponseAction.Drop
  end
  event('SUSPENDED', id, name)
  -- After suspend, keep native ownership even when our callback fails.
  -- The holder can expire only with the sanitized response.
  local ok, err = pcall(function()
    if name:match('^callback%-after%.') then error('synthetic after suspend') end
    -- Raw wire echo is only for synthetic correlation. Production authority
    -- would receive a bounded canonical IPv4 batch, not raw DNS.
    if not registrar:send(string.format('%010d:', id) .. wire) then
      event('SEND_FAILED', id)
      local obj = take(id)
      if obj then resume(obj, id) end -- no positive restore on failed send
    else
      event('REGISTRATION_SENT', id)
    end
  end)
  if not ok then event('CALLBACK_FAILED', id, err) end
  return DNSResponseAction.Allow
end
addResponseAction(AllRule(), LuaResponseAction(function(dr)
  local ok, action = pcall(hold, dr)
  if not ok then event('CALLBACK_FAILED', '-', action); return DNSResponseAction.Drop end
  return action
end))

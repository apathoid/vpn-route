-- Research only. Synthetic A responses; no real classification or network policy.
setLocal('127.0.0.1:' .. os.getenv('C06_FRONTEND'))
setACL({'127.0.0.1/32'})
newServer({address='127.0.0.1:' .. os.getenv('C06_UPSTREAM')}):setUp()
local suffix = newDNSName('match.test.')
local registrar = newNetworkEndpoint(os.getenv('C06_REGISTRAR'))
local listener = newNetworkListener()
local sequence = 0
local function u16(n)
  return string.char(math.floor(n / 256), n % 256)
end
local function receive(_, message, _from)
  pcall(function()
    local digits, verdict = message:match('^(%d%d%d%d%d%d%d%d%d%d):([A-Z]+)$')
    if not digits or (verdict ~= 'ACK' and verdict ~= 'NACK') then return end
    local id = tonumber(digits)
    if id < 1 or id > sequence then return end
    local obj = getAsynchronousObject(math.floor(id / 65536), id % 65536)
    if verdict == 'ACK' then
      local dr = obj:getDR()
      local wire = dr:getTag('c06-original')
      if #wire < 12 then return end
      dr:setContent(wire)
    end
    obj:resume()
  end)
end
assert(listener:addUnixListeningEndpoint(os.getenv('C06_REPLY'), 0, receive))
listener:start()
local function hold(dr)
  if not dr.qname:isPartOf(suffix) then return DNSResponseAction.Allow end
  local name = dr.qname:toString()
  if name:match('^callback%-before%.') then error('synthetic callback failure') end
  local wire = dr:getContent()
  if #wire < 12 or sequence >= 4294967295 then return DNSResponseAction.Drop end
  sequence = sequence + 1
  local id = sequence
  -- A sanitized SERVFAIL is the only object that can expire automatically.
  local fallback = wire:sub(1,2) .. string.char(128 + wire:byte(3) % 2, 2)
    .. u16(1) .. u16(0) .. u16(0) .. u16(0)
    .. dr.qname:toDNSString() .. u16(dr.qtype) .. u16(dr.qclass)
  dr:setTag('c06-original', wire)
  dr:setContent(fallback)
  if not dr:suspend(math.floor(id / 65536), id % 65536, 500) then
    return DNSResponseAction.Drop
  end
  if name:match('^callback%-after%.') then error('synthetic callback failure') end
  -- In this experiment only, a synthetic registrar reads the original wire.
  -- Production root must never parse DNS; it receives a bounded IPv4 batch.
  registrar:send(string.format('%010d:', id) .. wire)
  return DNSResponseAction.Allow
end
addResponseAction(AllRule(), LuaResponseAction(function(dr)
  local ok, action = pcall(hold, dr)
  if not ok then return DNSResponseAction.Drop end
  return action
end))

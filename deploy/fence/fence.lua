-- The fence at the end of a Dovecot backend's userdb chain. It asks the dovproxy
-- fence agent on the same host whether this backend owns the user. Only a yes lets
-- the lookup succeed; a no, an error or a timeout makes it a temporary failure, so a
-- login or delivery for a user this backend does not own never opens the mailstore.
--
-- The address is the agent's fence.listen. The lookup's protocol goes along, because
-- for doveadm the agent also says yes to a user of the mirror pool, and to a user
-- whose move between pools syncs the mail to or from this backend, so that doveadm
-- sync can reach their mail here.
local fence_url = "http://127.0.0.1:7002/fence"
local client

function script_init()
  client = dovecot.http.client({
    connect_timeout = "1s",
    request_timeout = "1s",
    request_absolute_timeout = "1s",
    request_max_attempts = 1,
    user_agent = "dovecot-fence",
  })
  return 0
end

function auth_userdb_lookup(req)
  local protocol = req.protocol
  if protocol == nil or string.match(protocol, "^[%w_-]+$") == nil then
    protocol = ""
  end
  local request = client:request({ url = fence_url .. "?protocol=" .. protocol, method = "POST" })
  request:add_header("Content-Type", "text/plain")
  request:set_payload(req.user)
  local ok, response = pcall(request.submit, request)
  if not ok then
    return dovecot.auth.USERDB_RESULT_INTERNAL_FAILURE, "fence: " .. tostring(response)
  end
  local status = response:status()
  local body = response:payload()
  if status == 200 then
    local epoch = string.match(body, "^(%d+)$")
    if epoch ~= nil then
      return dovecot.auth.USERDB_RESULT_OK, { fence_epoch = epoch }
    end
  end
  return dovecot.auth.USERDB_RESULT_INTERNAL_FAILURE,
    "fence: " .. req.user .. " refused: " .. tostring(status) .. " " .. string.gsub(body, "%s+$", "")
end

-- doveadm user '*' and doveadm -A list users through every userdb. The fence lists
-- none, so the other userdbs' lists stand.
function auth_userdb_iterate()
  return {}
end

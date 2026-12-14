module('luci.controller.airdock', package.seeall)

function index()
    local page = entry({'admin', 'services', 'airdock', 'proxy'}, call('proxy'), nil)
    page.leaf = true
    page.acl_depends = {'luci-app-airdock'}
end

function proxy(...)
    local http = require 'luci.http'
    local json = require 'luci.jsonc'
    local nixio = require 'nixio'
    local fs = require 'nixio.fs'
    local ubus = require 'ubus'
    local method = http.getenv('REQUEST_METHOD') or 'GET'
    local path = '/' .. table.concat({...}, '/')
    local read = {['/'] = true, ['/api/state'] = true}
    local write = {
        ['/api/check'] = true, ['/api/renew'] = true,
        ['/api/login'] = true, ['/api/login/code'] = true, ['/api/login/resend'] = true,
        ['/api/automation/settings'] = true, ['/api/automation/run'] = true,
        ['/api/manager/preflight'] = true, ['/api/manager/chunk'] = true,
        ['/api/manager/finish'] = true, ['/api/manager/cancel'] = true,
        ['/api/manager/backups/settings'] = true, ['/api/manager/backups/prune'] = true,
        ['/api/manager/backups/confirm'] = true, ['/api/manager/backups/release'] = true,
        ['/api/manager/backups/clock-confirm'] = true,
        ['/api/manager/records-delete'] = true, ['/api/manager/settings'] = true,
        ['/api/manager/ack'] = true, ['/api/network/scan'] = true, ['/api/network/select'] = true,
        ['/api/jit/auto-settings'] = true,
        ['/api/jit/launch'] = true, ['/api/jit/ddi-fetch'] = true, ['/api/jit/token'] = true
    }
    local function fail(code, text)
        http.status(code)
        http.header('Cache-Control', 'no-store')
        http.header('X-Content-Type-Options', 'nosniff')
        http.prepare_content('application/json')
        http.write(json.stringify({error = text}))
    end
    if not ((method == 'GET' and read[path]) or (method == 'POST' and write[path])) then
        return fail(404, '接口不存在')
    end
    local secure = http.getenv('HTTPS') == 'on'
    local sid = http.getcookie(secure and 'sysauth_https' or 'sysauth_http')
    if not sid or #sid ~= 32 or sid:find('[^0-9a-f]') then
        return fail(401, '请先登录 iStoreOS')
    end
    local bus = ubus.connect()
    if not bus then return fail(503, '系统权限服务不可用') end
    local access = bus:call('session', 'access', {
        ubus_rpc_session = sid,
        scope = 'uci',
        object = 'airdock',
        ['function'] = method == 'POST' and 'write' or 'read'
    })
    bus:close()
    if not access or not access.access then
        return fail(403, '登录已过期或权限不足')
    end
    local body
    if method == 'POST' then
        local origin = (secure and 'https://' or 'http://') .. (http.getenv('HTTP_HOST') or '')
        local content_type = (http.getenv('CONTENT_TYPE') or ''):match('^([^;]+)')
        if content_type ~= 'application/json' or http.getenv('HTTP_ORIGIN') ~= origin then
            return fail(403, '请求来源校验失败')
        end
        local length = tonumber(http.getenv('CONTENT_LENGTH'))
        if not length or length < 1 or length > 65536 then
            return fail(413, '请求长度无效')
        end
        body = http.content()
        if not body or #body ~= length then
            return fail(400, '请求不完整')
        end
    end
    local cred_raw = fs.readfile('/etc/airdock/credentials.json') or fs.readfile('/etc/altkeeper/credentials.json') or ''
    local credentials = json.parse(cred_raw)
    if not credentials or not credentials.web_pin then
        return fail(503, '管理密码尚未配置')
    end
    local uci = require('luci.model.uci').cursor()
    local bind = uci:get('airdock', 'main', 'bind') or '127.0.0.1'
    local port = tonumber(uci:get('airdock', 'main', 'port')) or 8787
    if not require('luci.ip').IPv4(bind) then return fail(503, '监听地址无效') end
    if bind == '0.0.0.0' then bind = '127.0.0.1' end
    local local_address = false
    for _, addr in ipairs(nixio.getifaddrs()) do
        if addr.family == 'inet' and addr.addr == bind then
            local_address = true
            break
        end
    end
    if not local_address then return fail(503, '监听地址必须属于软路由本机') end
    local timeout = (path == '/api/jit/launch' or path == '/api/jit/ddi-fetch') and 120 or 25
    local code, response, buffer, sock = require('luci.httpclient').request_raw(
        'http://' .. bind .. ':' .. tostring(port) .. path,
        {
            method = method,
            body = body,
            depth = 0,
            rcvtimeo = timeout,
            headers = {
                Authorization = 'Basic ' .. nixio.bin.b64encode('luci:' .. credentials.web_pin),
                ['Content-Type'] = 'application/json',
                ['X-Requested-With'] = 'airdock'
            }
        }
    )
    if not code then return fail(502, 'AirDock 服务暂不可用，请检查运行状态') end
    local rlen = tonumber(response.headers['Content-Length'] or response.headers['content-length'])
    if not rlen or rlen > 2097152 then
        sock:close()
        return fail(502, '服务响应异常')
    end
    buffer = buffer or ''
    if #buffer < rlen then
        local more = sock:recvall(rlen - #buffer)
        if not more then
            sock:close()
            return fail(502, '服务响应不完整')
        end
        buffer = buffer .. more
    end
    sock:close()
    http.status(code)
    http.header('Cache-Control', 'no-store')
    http.header('X-Content-Type-Options', 'nosniff')
    http.header('X-Frame-Options', 'SAMEORIGIN')
    http.header('Referrer-Policy', 'no-referrer')
    http.header('Content-Security-Policy', "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
    http.prepare_content(response.headers['content-type'] or response.headers['Content-Type'] or 'application/json')
    http.write(buffer)
end

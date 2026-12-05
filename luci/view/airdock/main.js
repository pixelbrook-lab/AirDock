'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require fs';
'require poll';

var serviceList = rpc.declare({object: 'service', method: 'list', params: ['name'], expect: {'': {}}});

return view.extend({
  load: function() { return uci.load('airdock'); },
  render: function() {
    var m = new form.Map('airdock', 'AirDock', '轻量级单二进制原生服务，无需 Python 与 Docker。负责 iOS 本地签发、自动续签与远程 TXM JIT。');
    var s = m.section(form.NamedSection, 'main', 'main', '服务设置');
    var o = s.option(form.Flag, 'enabled', '启用 AirDock 服务');
    o.rmempty = false;

    o = s.option(form.Value, 'bind', '监听地址');
    o.datatype = 'ip4addr';
    o.rmempty = false;
    o.description = '127.0.0.1 仅供 LuCI 内部访问；填写本机局域网地址可同时保留独立端口密码入口。';

    o = s.option(form.Value, 'phone', '默认设备地址（可选）');
    o.placeholder = '10.66.66.4:49152';
    o.description = '留空则按设备注册表与事件监听自动连接，支持局域网与 WireGuard。';
    o.validate = function(section, value) {
      if (!value) return true;
      var a = value.split(':'), oct = a[0].split('.');
      return a.length === 2 && oct.length === 4 && oct.every(function(n) {
        return /^\d{1,3}$/.test(n) && +n <= 255;
      }) && /^\d+$/.test(a[1]) && +a[1] > 0 && +a[1] <= 65535 || '请填写 IPv4:端口';
    };

    var status = E('p', {}, '正在读取服务状态…');
    function refresh() {
      return serviceList('airdock').then(function(r) {
        var ins = (r.airdock || {}).instances || {};
        var running = !!(ins.daemon || {}).running;
        status.textContent = 'AirDock 单二进制进程：' + (running ? '运行中' : '未运行');
      }).catch(function() { status.textContent = '无法读取服务状态'; });
    }
    function button(title, action) {
      var btn = E('button', {'type': 'button', 'class': 'btn cbi-button'}, title);
      btn.addEventListener('click', function(ev) {
        ev.preventDefault();
        btn.disabled = true;
        status.textContent = '正在执行：' + title;
        fs.exec('/etc/init.d/airdock', [action]).then(function(r) {
          if (r.code) throw new Error(r.stderr || '操作失败');
          return refresh();
        }).catch(function(e) {
          status.textContent = '操作失败：' + e.message;
        }).finally(function() { btn.disabled = false; });
      });
      return btn;
    }

    var url = '/cgi-bin/luci/admin/services/airdock/proxy/';
    var panel = E('div', {}, [
      E('h3', {}, '运行状态'),
      status,
      E('div', {'style': 'display:flex;gap:10px;margin-bottom:12px'}, [
        button('启动', 'start'),
        button('临时停止', 'stop'),
        button('重启服务', 'restart')
      ]),
      E('a', {'class': 'btn', 'href': url, 'target': '_blank', 'rel': 'noopener'}, '在新窗口打开 AirDock'),
      E('iframe', {
        'src': url,
        'title': 'AirDock',
        'style': 'display:block;width:100%;height:1050px;border:0;margin-top:15px;',
        'load': function(ev) {
          var frame = ev.target;
          try {
            var doc = frame.contentDocument;
            function resize() {
              frame.style.height = Math.max(400, Math.ceil(doc.body.getBoundingClientRect().height), doc.body.scrollHeight) + 'px';
            }
            if (frame._sizeObserver) frame._sizeObserver.disconnect();
            frame._sizeObserver = new ResizeObserver(resize);
            frame._sizeObserver.observe(doc.body);
            resize();
          } catch (e) {}
        }
      })
    ]);
    poll.add(refresh, 5);
    refresh();
    return m.render().then(function(node) { return E('div', {}, [node, panel]); });
  }
});

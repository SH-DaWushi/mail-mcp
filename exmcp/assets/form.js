(() => {
  'use strict';
  if (location.search) history.replaceState(null, '', location.pathname);
  const id = name => document.getElementById(name);
  const form = document.querySelector('form');
  const fields = form.elements;
  const config = JSON.parse(form.dataset.initial);
  const {managed, email_domains: domains, email, ...connection} = config;
  const ports = {
    imap: {ssl: 993, starttls: 143},
    pop3: {ssl: 995, starttls: 110},
    smtp: {ssl: 465, starttls: 587}
  };
  const settings = id('settings');
  const password = id('password');
  const reveal = id('reveal');
  const status = id('status');
  const help = status.textContent;
  const error = id('error');
  const outgoing = fields.smtp_enabled;
  const initial = String(config.protocol || 'ews').toLowerCase();
  let protocol = Object.hasOwn(ports, initial) ? initial : 'ews';
  fields.protocol.value = protocol;
  fields.email.value = email || '';
  if (domains?.length) {
    id('domains').textContent = '允许的邮箱域：' + domains.map(domain => '@' + domain).join('、');
    id('domains').hidden = false;
    fields.email.placeholder = 'name@' + domains[0];
  }
  for (const key of ['imap_sent', 'domain', 'service_endpoint', 'version', 'smtp_host']) {
    fields[key].value = config[key] || '';
  }
  fields.auth_type.value = /^(basic|digest)$/i.test(config.auth_type)
    ? config.auth_type.toLowerCase() : 'NTLM';
  outgoing.checked = config.smtp_enabled === true;
  fields.smtp_security.value = config.smtp_security === 'starttls' ? 'starttls' : 'ssl';
  fields.smtp_port.value = config.smtp_port || ports.smtp[fields.smtp_security.value];
  // Preserve manual changes, but never silently reuse a host for another protocol.
  const servers = new Map();
  if (protocol !== 'ews') servers.set(protocol, config);

  function toggle(name, visible) {
    const group = id(name);
    group.hidden = group.disabled = !visible;
  }

  function refresh() {
    const ews = protocol === 'ews';
    const primary = ews ? fields.service_endpoint.value.trim() || 'Exchange · 自动发现'
                        : fields.host.value.trim() || '请填写服务器';
    const extra = protocol !== 'smtp' && outgoing.checked;
    toggle('outgoing', extra);
    const suffix = extra ? ' / SMTP: ' + (fields.smtp_host.value.trim() || '未填写') : '';
    id('target').textContent = primary + suffix;
  }

  function selectProtocol(next) {
    if (next !== protocol && protocol !== 'ews') {
      servers.set(protocol, {host: fields.host.value, port: fields.port.value, security: fields.security.value});
    }
    protocol = next;
    const ews = next === 'ews';
    toggle('ews', ews);
    toggle('server', !ews);
    id('sent').hidden = fields.imap_sent.disabled = next !== 'imap';
    id('include').hidden = outgoing.disabled = next === 'smtp';
    if (!ews) {
      const server = servers.get(next) || {};
      fields.host.value = server.host || '';
      fields.host.placeholder = next + '.example.com';
      fields.security.value = server.security === 'starttls' ? 'starttls' : 'ssl';
      fields.port.value = server.port || ports[next][fields.security.value];
      id('serverLabel').textContent = next === 'smtp' ? '发件服务器' : '收件服务器';
    }
    settings.open = !ews || outgoing.checked || Boolean(fields.service_endpoint.value);
    refresh();
  }

  function showManaged() {
    id('picker').disabled = id('picker').hidden = settings.hidden = true;
    settings.querySelectorAll('input, select').forEach(input => { input.disabled = true; });
    const row = (label, value) => {
      const name = document.createElement('dt');
      const detail = document.createElement('dd');
      name.textContent = label;
      detail.textContent = value;
      id('conditions').append(name, detail);
    };
    const server = (host, port, security) => {
      const address = host.includes(':') ? '[' + host + ']' : host;
      return address + ':' + port + ' · ' + (security === 'starttls' ? 'STARTTLS' : 'SSL/TLS');
    };
    if (protocol === 'ews') {
      row('EWS', config.service_endpoint || '按邮箱域自动发现');
      row('认证方式', 'HTTPS · ' + config.auth_type);
      if (config.domain) row('登录域', config.domain);
      if (config.version) row('版本', config.version);
      if (config.default_timezone) row('时区', config.default_timezone);
    } else {
      row(protocol.toUpperCase(), server(config.host, config.port, config.security));
      if (protocol === 'imap' && config.imap_sent) row('已发送', config.imap_sent);
    }
    if (config.smtp_enabled) row('SMTP', server(config.smtp_host, config.smtp_port, config.smtp_security));
    id('managed').hidden = false;
  }

  if (managed) {
    showManaged();
  } else {
    selectProtocol(protocol);
    fields.security.addEventListener('change', () => {
      fields.port.value = ports[protocol][fields.security.value];
    });
    fields.smtp_security.addEventListener('change', () => {
      fields.smtp_port.value = ports.smtp[fields.smtp_security.value];
    });
    form.addEventListener('change', event => {
      if (event.target.name === 'protocol') selectProtocol(event.target.value);
    });
    settings.addEventListener('input', refresh);
    settings.addEventListener('invalid', () => { settings.open = true; }, true);
  }
  function mask(show) {
    password.type = show ? 'text' : 'password';
    reveal.setAttribute('aria-pressed', String(show));
  }
  reveal.addEventListener('click', () => mask(password.type === 'password'));

  async function submit(data) {
    const response = await fetch('/submit', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(data), mode: 'same-origin', redirect: 'error', cache: 'no-store'
    });
    return response.json();
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (id('fields').disabled) return;
    const data = Object.fromEntries(new FormData(form));
    for (const key in data) {
      if (key !== 'password' && key !== 'token') data[key] = data[key].trim();
    }
    if (managed) {
      // Disabled controls are absent from FormData. The server independently
      // checks the submitted connection against the administrator's policy.
      Object.assign(data, connection);
    } else {
      data.smtp_enabled = protocol !== 'smtp' && outgoing.checked;
      if (protocol === 'ews' && config.default_timezone) data.default_timezone = config.default_timezone;
      if (data.port) data.port = Number(data.port);
      if (data.smtp_port) data.smtp_port = Number(data.smtp_port);
    }
    error.textContent = '';
    id('reason').hidden = true;
    id('fields').disabled = true;
    mask(false);
    password.value = '';
    status.textContent = '正在验证邮箱与服务器，请稍候…';
    id('submit').textContent = '验证中…';
    let result;
    try {
      result = await submit(data);
    } catch {
      error.textContent = '无法连接本机认证服务。请检查连接，若页面已超时，请重新发起认证。';
    }
    if (result?.ok === true) {
      form.remove();
      document.querySelector('header').hidden = true;
      id('success').hidden = false;
      id('success').focus();
      return;
    }
    id('fields').disabled = false;
    error.textContent ||= result?.message || '验证未通过。请核对账号及服务器设置。';
    status.textContent = help;
    id('submit').textContent = '重新验证并保存';
    error.focus();
  });
  id('fields').disabled = false;
})();

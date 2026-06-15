// Default Firewalld zones definition
const DEFAULT_ZONES = [
  { id: 'drop', name: 'drop', desc: 'Unsolicited packets are dropped. Only outgoing allowed.', target: 'DROP', services: [] },
  { id: 'block', name: 'block', desc: 'Unsolicited packets are rejected with icmp-host-prohibited.', target: 'REJECT', services: [] },
  { id: 'public', name: 'public', desc: 'Default zone. Trust level is low. SSH allowed.', target: 'default', services: ['ssh', 'dhcpv6-client'] },
  { id: 'external', name: 'external', desc: 'For external networks. Masquerading enabled. SSH allowed.', target: 'default', masquerade: true, services: ['ssh'] },
  { id: 'dmz', name: 'dmz', desc: 'For computers in demilitarized zone. SSH allowed.', target: 'default', services: ['ssh'] },
  { id: 'work', name: 'work', desc: 'For work networks. SSH and DHCPv6-client allowed.', target: 'default', services: ['ssh', 'dhcpv6-client'] },
  { id: 'home', name: 'home', desc: 'For home networks. SSH, mdns, and dhcpv6-client allowed.', target: 'default', services: ['ssh', 'dhcpv6-client', 'mdns'] },
  { id: 'internal', name: 'internal', desc: 'For internal networks. Moderate trust level.', target: 'default', services: ['ssh', 'dhcpv6-client', 'mdns', 'samba-client'] },
  { id: 'trusted', name: 'trusted', desc: 'All network connections are accepted (highly open).', target: 'ACCEPT', services: [] }
];

// Default well-known services list in RHEL
const RHEL_SERVICES = [
  { id: 'ssh', name: 'SSH', port: '22/tcp', desc: 'Secure Shell remote login' },
  { id: 'http', name: 'HTTP', port: '80/tcp', desc: 'Hypertext Transfer Protocol' },
  { id: 'https', name: 'HTTPS', port: '443/tcp', desc: 'Secure HTTP' },
  { id: 'ftp', name: 'FTP', port: '21/tcp', desc: 'File Transfer Protocol' },
  { id: 'dns', name: 'DNS', port: '53/tcp, 53/udp', desc: 'Domain Name System service' },
  { id: 'dhcp', name: 'DHCP', port: '67/udp', desc: 'Dynamic Host Configuration Server' },
  { id: 'dhcpv6-client', name: 'DHCPv6 Client', port: '546/udp', desc: 'IPv6 DHCP Client' },
  { id: 'mysql', name: 'MySQL', port: '3306/tcp', desc: 'MySQL / MariaDB database server' },
  { id: 'postgresql', name: 'PostgreSQL', port: '5432/tcp', desc: 'PostgreSQL database server' },
  { id: 'smtp', name: 'SMTP', port: '25/tcp', desc: 'Simple Mail Transfer Protocol' },
  { id: 'imap', name: 'IMAP', port: '143/tcp', desc: 'Internet Message Access Protocol' },
  { id: 'rdp', name: 'RDP', port: '3389/tcp', desc: 'Remote Desktop Protocol' }
];

// Rich rule templates
const RULE_TEMPLATES = [
  {
    name: "Secure SSH (Restrict to Subnet)",
    desc: "Blocks global SSH and allows only a specific admin subnet (192.168.1.0/24)",
    action: (zone) => {
      // Remove default ssh service if enabled
      zone.services = zone.services.filter(s => s !== 'ssh');
      // Add a rich rule
      zone.richRules.push({
        id: 'tpl-ssh-lockdown',
        family: 'ipv4',
        source: '192.168.1.0/24',
        dest: '',
        elementType: 'service',
        elementVal: 'ssh',
        action: 'accept',
        rejectType: '',
        log: false,
        limitVal: ''
      });
    }
  },
  {
    name: "Rate-limit Ping (ICMP Control)",
    desc: "Limits incoming ICMP packets (pings) to 2 per minute to prevent flooding",
    action: (zone) => {
      zone.richRules.push({
        id: 'tpl-ping-limit',
        family: 'ipv4',
        source: '',
        dest: '',
        elementType: 'protocol',
        elementVal: 'icmp',
        action: 'accept',
        rejectType: '',
        log: false,
        limitVal: '2/m'
      });
    }
  },
  {
    name: "Block Threat IP Range",
    desc: "Drops all connections coming from malicious subnet (203.0.113.0/24) immediately",
    action: (zone) => {
      zone.richRules.push({
        id: 'tpl-block-subnet',
        family: 'ipv4',
        source: '203.0.113.0/24',
        dest: '',
        elementType: 'none',
        elementVal: '',
        action: 'drop',
        rejectType: '',
        log: true,
        logPrefix: 'MALICIOUS-TRAFFIC: ',
        logLevel: 'warning',
        logLimit: '1/m',
        limitVal: ''
      });
    }
  },
  {
    name: "HTTP Port Forwarding (80 -> 8080)",
    desc: "Forwards port 80 incoming traffic to local container/app on 8080",
    action: (zone) => {
      zone.masquerade = true;
      zone.portForwards.push({
        id: 'tpl-fwd-web',
        port: '80',
        protocol: 'tcp',
        toport: '8080',
        toaddr: ''
      });
    }
  }
];

// App State
let activeZoneId = 'public';
let zonesState = {};

// Deep clone helper to initialize state
function initializeState() {
  zonesState = {};
  DEFAULT_ZONES.forEach(z => {
    zonesState[z.id] = {
      id: z.id,
      name: z.name,
      desc: z.desc,
      target: z.target,
      masquerade: !!z.masquerade,
      services: [...z.services],
      customPorts: [],
      portForwards: [],
      richRules: []
    };
  });
}

// Validation Regex Formulas
const REGEX_PORT = /^\d+(-\d+)?$/;
const REGEX_IP = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/; // Matches simple IPv4 and CIDR
const REGEX_IPV6 = /^[a-fA-F0-9:]+(?:\/\d{1,3})?$/; // Simple IPv6 & CIDR
const REGEX_MAC = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;
const REGEX_LIMIT = /^\d+\/[smhd]$/;

// DOM Elements
const zoneListContainer = document.getElementById('zone-list-container');
const servicesGridContainer = document.getElementById('services-grid-container');
const customPortsContainer = document.getElementById('custom-ports-container');
const forwardsListContainer = document.getElementById('forwards-list-container');
const richRulesContainer = document.getElementById('rich-rules-container');
const templatesContainer = document.getElementById('templates-container');
const commandsBody = document.getElementById('terminal-commands-body');
const xmlContainer = document.getElementById('xml-output-container');

const zoneTargetSelect = document.getElementById('zone-target');
const zoneMasqueradeCheck = document.getElementById('zone-masquerade');

// Modals & Forms inputs
const richWizardModal = document.getElementById('rich-wizard-modal');
const rrFamily = document.getElementById('rr-family');
const rrAction = document.getElementById('rr-action');
const rrRejectTypeWrapper = document.getElementById('rr-reject-type-wrapper');
const rrRejectType = document.getElementById('rr-reject-type');
const rrSource = document.getElementById('rr-source');
const rrDest = document.getElementById('rr-dest');
const rrElementType = document.getElementById('rr-element-type');
const rrLogEnable = document.getElementById('rr-log-enable');
const rrLimitVal = document.getElementById('rr-limit-val');

// Modal Elements Groups
const rrElServiceGroup = document.getElementById('rr-el-service-group');
const rrElService = document.getElementById('rr-el-service');
const rrElPortGroup = document.getElementById('rr-el-port-group');
const rrElPortVal = document.getElementById('rr-el-port-val');
const rrElPortProto = document.getElementById('rr-el-port-proto');
const rrElProtoGroup = document.getElementById('rr-el-proto-group');
const rrElProto = document.getElementById('rr-el-proto');
const rrElForwardGroup = document.getElementById('rr-el-forward-group');
const rrElFwdPort = document.getElementById('rr-el-fwd-port');
const rrElFwdProto = document.getElementById('rr-el-fwd-proto');
const rrElFwdToport = document.getElementById('rr-el-fwd-toport');
const rrElFwdToaddr = document.getElementById('rr-el-fwd-toaddr');

// Log details
const rrLogConfigWrapper = document.getElementById('rr-log-config-wrapper');
const rrLogPrefix = document.getElementById('rr-log-prefix');
const rrLogLevel = document.getElementById('rr-log-level');
const rrLogLimit = document.getElementById('rr-log-limit');

// Toast
const toastCopied = document.getElementById('toast-copied');

// Initialize Application
function init() {
  initializeState();
  setupEventListeners();
  renderAll();
}

// Register DOM Handlers
function setupEventListeners() {
  // Tabs switcher
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
      
      tab.classList.add('active');
      document.getElementById(tab.dataset.tab).classList.add('active');
    });
  });

  // Zone select overrides
  zoneTargetSelect.addEventListener('change', (e) => {
    zonesState[activeZoneId].target = e.target.value;
    renderOutputs();
  });

  zoneMasqueradeCheck.addEventListener('change', (e) => {
    zonesState[activeZoneId].masquerade = e.target.checked;
    renderOutputs();
    renderPortForwards();
  });

  // Add Custom Port
  document.getElementById('btn-add-port').addEventListener('click', addCustomPort);

  // Add Port Forward
  document.getElementById('btn-add-forward').addEventListener('click', addPortForward);

  // Reset Application
  document.getElementById('btn-reset').addEventListener('click', () => {
    if (confirm("Are you sure you want to reset all configurations to RHEL defaults?")) {
      init();
      showToast("Configuration reset to defaults.");
    }
  });

  // Export Bash Script
  document.getElementById('btn-export-script').addEventListener('click', exportShellScript);

  // Copy buttons
  document.getElementById('btn-copy-terminal').addEventListener('click', () => {
    const lines = Array.from(commandsBody.querySelectorAll('.command-text, .command-comment'))
      .map(el => el.textContent)
      .join('\n');
    copyToClipboard(lines);
  });

  document.getElementById('btn-copy-xml').addEventListener('click', () => {
    copyToClipboard(xmlContainer.innerText);
  });

  // Modal open & close
  document.getElementById('btn-open-rich-wizard').addEventListener('click', openRichWizard);
  document.getElementById('btn-close-rich-wizard').addEventListener('click', closeRichWizard);
  document.getElementById('btn-cancel-rich-wizard').addEventListener('click', closeRichWizard);
  document.getElementById('btn-save-rich-rule').addEventListener('click', saveRichRule);

  // Wizard Element Type visibility toggle
  rrElementType.addEventListener('change', (e) => {
    rrElServiceGroup.style.display = e.target.value === 'service' ? 'block' : 'none';
    rrElPortGroup.style.display = e.target.value === 'port' ? 'block' : 'none';
    rrElProtoGroup.style.display = e.target.value === 'protocol' ? 'block' : 'none';
    rrElForwardGroup.style.display = e.target.value === 'forward-port' ? 'block' : 'none';
  });

  // Action Reject Type toggler
  rrAction.addEventListener('change', (e) => {
    rrRejectTypeWrapper.style.display = e.target.value === 'reject' ? 'block' : 'none';
  });

  // Log detailed options toggler
  rrLogEnable.addEventListener('change', (e) => {
    rrLogConfigWrapper.style.display = e.target.checked ? 'grid' : 'none';
  });
}

// Render everything based on state
function renderAll() {
  renderZones();
  renderServices();
  renderCustomPorts();
  renderPortForwards();
  renderRichRules();
  renderTemplates();
  renderOutputs();
}

// Renders the zones sidebar
function renderZones() {
  zoneListContainer.innerHTML = '';
  Object.values(zonesState).forEach(zone => {
    const isActive = zone.id === activeZoneId;
    const rulesCount = zone.customPorts.length + zone.portForwards.length + zone.richRules.length + zone.services.length;

    const div = document.createElement('div');
    div.className = `zone-item ${isActive ? 'active' : ''}`;
    div.innerHTML = `
      <div class="zone-item-header">
        <span class="zone-name">${zone.name}</span>
        <span class="zone-badge">${rulesCount} rules</span>
      </div>
      <div class="zone-desc" title="${zone.desc}">${zone.desc}</div>
    `;

    div.addEventListener('click', () => {
      activeZoneId = zone.id;
      document.querySelectorAll('.zone-item').forEach(el => el.classList.remove('active'));
      div.classList.add('active');
      
      // Update sidebar selectors
      zoneTargetSelect.value = zone.target;
      zoneMasqueradeCheck.checked = zone.masquerade;

      renderAll();
    });

    zoneListContainer.appendChild(div);
  });
}

// Renders standard services grid
function renderServices() {
  servicesGridContainer.innerHTML = '';
  const zone = zonesState[activeZoneId];

  RHEL_SERVICES.forEach(svc => {
    const isActive = zone.services.includes(svc.id);
    
    const div = document.createElement('div');
    div.className = `service-card ${isActive ? 'active' : ''}`;
    div.title = svc.desc;
    div.innerHTML = `
      <div class="service-header">
        <span class="service-title">${svc.name}</span>
        <span class="service-indicator"></span>
      </div>
      <div class="service-info">${svc.port}</div>
    `;

    div.addEventListener('click', () => {
      if (isActive) {
        zone.services = zone.services.filter(s => s !== svc.id);
      } else {
        zone.services.push(svc.id);
      }
      renderServices();
      renderOutputs();
      renderZones(); // update rule count
    });

    servicesGridContainer.appendChild(div);
  });
}

// Renders custom ports
function renderCustomPorts() {
  customPortsContainer.innerHTML = '';
  const zone = zonesState[activeZoneId];

  if (zone.customPorts.length === 0) {
    customPortsContainer.innerHTML = `
      <div class="empty-state">
        <span class="empty-state-icon">🔌</span>
        <div>No custom ports allowed</div>
      </div>
    `;
    return;
  }

  zone.customPorts.forEach((portObj, index) => {
    const div = document.createElement('div');
    div.className = 'port-item';
    div.innerHTML = `
      <span class="port-badge">${portObj.port}/${portObj.protocol}</span>
      <button class="remove-btn" title="Remove Port">&times;</button>
    `;

    div.querySelector('.remove-btn').addEventListener('click', () => {
      zone.customPorts.splice(index, 1);
      renderCustomPorts();
      renderOutputs();
      renderZones();
    });

    customPortsContainer.appendChild(div);
  });
}

// Add custom port
function addCustomPort() {
  const zone = zonesState[activeZoneId];
  const portInput = document.getElementById('port-number');
  const protoInput = document.getElementById('port-protocol');
  const portHint = document.getElementById('port-val-hint');

  const portVal = portInput.value.trim();
  const protoVal = protoInput.value;

  // Reset validation
  portInput.classList.remove('invalid');

  if (!portVal || !REGEX_PORT.test(portVal)) {
    portInput.classList.add('invalid');
    portHint.textContent = "Format must be integer (e.g. 80) or range (e.g. 8000-8010)";
    return;
  }

  // Double check integer ranges
  const segments = portVal.split('-');
  for (let seg of segments) {
    const val = parseInt(seg, 10);
    if (val < 1 || val > 65535) {
      portInput.classList.add('invalid');
      portHint.textContent = "Ports must be between 1 and 65535";
      return;
    }
  }

  // Check duplicates
  const isDuplicate = zone.customPorts.some(p => p.port === portVal && p.protocol === protoVal);
  if (isDuplicate) {
    alert("This port/protocol combination is already allowed.");
    return;
  }

  zone.customPorts.push({ port: portVal, protocol: protoVal });
  portInput.value = '';
  
  renderCustomPorts();
  renderOutputs();
  renderZones();
}

// Renders port forwarding list
function renderPortForwards() {
  forwardsListContainer.innerHTML = '';
  const zone = zonesState[activeZoneId];

  if (zone.portForwards.length === 0) {
    forwardsListContainer.innerHTML = `
      <div class="empty-state">
        <span class="empty-state-icon">🔄</span>
        <div>No port forwards configured</div>
      </div>
    `;
    return;
  }

  zone.portForwards.forEach((fwd, index) => {
    const destStr = fwd.toaddr ? `<span class="forward-ip">${fwd.toaddr}</span>:` : 'localhost:';
    const toPortStr = fwd.toport || fwd.port;

    const div = document.createElement('div');
    div.className = 'forward-item';
    div.innerHTML = `
      <div class="forward-info">
        <span>${fwd.port}/${fwd.protocol}</span>
        <span class="forward-arrow">&rarr;</span>
        <span>${destStr}${toPortStr}</span>
      </div>
      <button class="remove-btn" title="Remove Forward">&times;</button>
    `;

    div.querySelector('.remove-btn').addEventListener('click', () => {
      zone.portForwards.splice(index, 1);
      renderPortForwards();
      renderOutputs();
      renderZones();
    });

    forwardsListContainer.appendChild(div);
  });
}

// Add Port Forward
function addPortForward() {
  const zone = zonesState[activeZoneId];
  const portInput = document.getElementById('fwd-port');
  const protoSelect = document.getElementById('fwd-proto');
  const toportInput = document.getElementById('fwd-toport');
  const toaddrInput = document.getElementById('fwd-toaddr');

  const portVal = portInput.value.trim();
  const protoVal = protoSelect.value;
  const toportVal = toportInput.value.trim();
  const toaddrVal = toaddrInput.value.trim();

  // Reset errors
  portInput.classList.remove('invalid');
  toaddrInput.classList.remove('invalid');

  let hasError = false;

  if (!portVal || !/^\d+$/.test(portVal) || parseInt(portVal, 10) < 1 || parseInt(portVal, 10) > 65535) {
    portInput.classList.add('invalid');
    hasError = true;
  }

  if (toportVal && (!/^\d+$/.test(toportVal) || parseInt(toportVal, 10) < 1 || parseInt(toportVal, 10) > 65535)) {
    toportInput.classList.add('invalid');
    hasError = true;
  }

  if (toaddrVal && !REGEX_IP.test(toaddrVal)) {
    toaddrInput.classList.add('invalid');
    hasError = true;
  }

  if (hasError) return;

  // Add forward rule
  zone.portForwards.push({
    port: portVal,
    protocol: protoVal,
    toport: toportVal || '',
    toaddr: toaddrVal || ''
  });

  // Auto-enable masquerade when adding port forwards, since RHEL needs it to route correctly.
  zone.masquerade = true;
  zoneMasqueradeCheck.checked = true;

  // Clear inputs
  portInput.value = '';
  toportInput.value = '';
  toaddrInput.value = '';

  renderPortForwards();
  renderOutputs();
  renderZones();
}

// Renders visual rich rules cards
function renderRichRules() {
  richRulesContainer.innerHTML = '';
  const zone = zonesState[activeZoneId];

  if (zone.richRules.length === 0) {
    richRulesContainer.innerHTML = `
      <div class="empty-state">
        <span class="empty-state-icon">🛡️</span>
        <div>No rich rules configured</div>
      </div>
    `;
    return;
  }

  zone.richRules.forEach((rule, index) => {
    const cmdStr = buildRichRuleString(rule);
    
    // Construct readable title summary
    let actionDesc = rule.action.toUpperCase();
    if (rule.action === 'reject' && rule.rejectType) {
      actionDesc += ` (${rule.rejectType})`;
    }

    let sourceDesc = rule.source ? `from ${rule.source}` : 'any source';
    let destDesc = rule.dest ? `to ${rule.dest}` : '';
    let elementDesc = '';
    
    if (rule.elementType === 'service') {
      elementDesc = `service: ${rule.elementVal}`;
    } else if (rule.elementType === 'port') {
      elementDesc = `port: ${rule.elementVal}`;
    } else if (rule.elementType === 'protocol') {
      elementDesc = `protocol: ${rule.elementVal}`;
    } else if (rule.elementType === 'masquerade') {
      elementDesc = `masquerade`;
    } else if (rule.elementType === 'forward-port') {
      elementDesc = `forward-port: ${rule.elementVal}`;
    } else {
      elementDesc = `all packets`;
    }

    const card = document.createElement('div');
    card.className = `rule-card rule-${rule.action}`;
    card.innerHTML = `
      <div class="rule-header">
        <span class="rule-type-badge">${actionDesc}</span>
        <button class="remove-btn" title="Delete Rule">&times;</button>
      </div>
      <div class="rule-body">
        <div class="rule-summary">Apply <strong>${actionDesc}</strong> to <strong>${elementDesc}</strong> ${sourceDesc} ${destDesc}</div>
        ${rule.log ? `<div style="font-size:0.75rem; color:var(--accent-blue);">Logging: prefix "${rule.logPrefix || 'none'}", level "${rule.logLevel || 'default'}"${rule.logLimit ? `, rate-limit ${rule.logLimit}` : ''}</div>` : ''}
        ${rule.limitVal ? `<div style="font-size:0.75rem; color:var(--text-muted);">Execution limit: ${rule.limitVal}</div>` : ''}
        <div class="rule-syntax">${cmdStr}</div>
      </div>
    `;

    card.querySelector('.remove-btn').addEventListener('click', () => {
      zone.richRules.splice(index, 1);
      renderRichRules();
      renderOutputs();
      renderZones();
    });

    richRulesContainer.appendChild(card);
  });
}

// Renders the quick rules templates list
function renderTemplates() {
  templatesContainer.innerHTML = '';
  
  RULE_TEMPLATES.forEach((tpl, index) => {
    const div = document.createElement('div');
    div.className = 'template-item';
    div.innerHTML = `
      <div class="template-info">
        <span class="template-name">${tpl.name}</span>
        <span class="template-desc">${tpl.desc}</span>
      </div>
      <button class="btn btn-outline btn-sm">Apply</button>
    `;

    div.querySelector('button').addEventListener('click', () => {
      const zone = zonesState[activeZoneId];
      tpl.action(zone);
      
      showToast(`Applied template: "${tpl.name}"`);
      renderAll();
    });

    templatesContainer.appendChild(div);
  });
}

// Build Firewalld Rich Rule CLI Syntax
function buildRichRuleString(rule) {
  let parts = ['rule'];
  
  if (rule.family) {
    parts.push(`family="${rule.family}"`);
  }
  
  if (rule.source) {
    const isMac = REGEX_MAC.test(rule.source);
    parts.push(`source ${isMac ? 'mac' : 'address'}="${rule.source}"`);
  }
  
  if (rule.dest) {
    parts.push(`destination address="${rule.dest}"`);
  }

  // Match elements
  if (rule.elementType === 'service') {
    parts.push(`service name="${rule.elementVal}"`);
  } else if (rule.elementType === 'port') {
    const [p, proto] = rule.elementVal.split('/');
    parts.push(`port port="${p}" protocol="${proto}"`);
  } else if (rule.elementType === 'protocol') {
    parts.push(`protocol value="${rule.elementVal}"`);
  } else if (rule.elementType === 'masquerade') {
    parts.push(`masquerade`);
  } else if (rule.elementType === 'forward-port') {
    // format incomingPort/protocol->toport/toaddr
    const match = rule.elementVal.match(/^([^/]+)\/([^/]+)->([^/]*)\/(.*)$/);
    if (match) {
      const [, p, proto, toport, toaddr] = match;
      let fwdStr = `forward-port port="${p}" protocol="${proto}"`;
      if (toport) fwdStr += ` to-port="${toport}"`;
      if (toaddr) fwdStr += ` to-addr="${toaddr}"`;
      parts.push(fwdStr);
    }
  }

  // Log configurations
  if (rule.log) {
    let logStr = 'log';
    if (rule.logPrefix) logStr += ` prefix="${rule.logPrefix}"`;
    if (rule.logLevel) logStr += ` level="${rule.logLevel}"`;
    if (rule.logLimit) logStr += ` limit value="${rule.logLimit}"`;
    parts.push(logStr);
  }

  // Rate Limiting
  if (rule.limitVal) {
    parts.push(`limit value="${rule.limitVal}"`);
  }

  // Action
  if (rule.action === 'accept') {
    parts.push('accept');
  } else if (rule.action === 'drop') {
    parts.push('drop');
  } else if (rule.action === 'reject') {
    if (rule.rejectType) {
      parts.push(`reject type="${rule.rejectType}"`);
    } else {
      parts.push('reject');
    }
  }

  return parts.join(' ');
}

// Render dynamic CLI commands console and XML file structure
function renderOutputs() {
  const zone = zonesState[activeZoneId];
  
  // 1. GENERATED COMMANDS COMPILE
  commandsBody.innerHTML = '';
  
  // Helper to append a line
  const addCmd = (cmd, comment = '', isRootPrompt = true) => {
    const div = document.createElement('div');
    div.className = 'command-line';
    
    let html = '';
    if (comment) {
      html += `<span class="command-comment"># ${comment}</span><br>`;
    }
    if (isRootPrompt) {
      html += `<span class="command-prompt"># </span>`;
    }
    html += `<span class="command-text">${cmd}</span>`;
    div.innerHTML = html;
    commandsBody.appendChild(div);
  };

  addCmd(`systemctl status firewalld`, `Verify firewalld service status`);

  // Target config
  if (zone.target !== 'default') {
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --set-target=${zone.target}`, `Set default target policy for ${zone.name}`);
  } else {
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --set-target=default`, `Set default target policy for ${zone.name}`);
  }

  // Masquerade
  if (zone.masquerade) {
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --add-masquerade`, `Enable NAT IP Masquerading`);
  } else {
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --remove-masquerade`, `Ensure IP Masquerading is disabled`, false);
  }

  // Services difference logic
  const defaultZoneData = DEFAULT_ZONES.find(d => d.id === zone.id);
  const defaultServices = defaultZoneData ? defaultZoneData.services : [];
  
  // Services to add
  zone.services.forEach(svc => {
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --add-service=${svc}`, `Allow service traffic`);
  });

  // Custom ports
  zone.customPorts.forEach(p => {
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --add-port=${p.port}/${p.protocol}`, `Allow custom port access`);
  });

  // Port forwards
  zone.portForwards.forEach(fwd => {
    let fwdArg = `port=${fwd.port}:proto=${fwd.protocol}`;
    if (fwd.toport) fwdArg += `:toport=${fwd.toport}`;
    if (fwd.toaddr) fwdArg += `:toaddr=${fwd.toaddr}`;
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --add-forward-port=${fwdArg}`, `Apply port forwarding mapping`);
  });

  // Rich Rules
  zone.richRules.forEach(rule => {
    const syntax = buildRichRuleString(rule);
    addCmd(`firewall-cmd --permanent --zone=${zone.name} --add-rich-rule='${syntax}'`, `Apply complex traffic filter`);
  });

  // Reload rules
  addCmd(`firewall-cmd --reload`, `Reload firewall-cmd rule database to activate runtime changes`);
  addCmd(`firewall-cmd --zone=${zone.name} --list-all`, `Query configuration status to verify active settings`);

  // 2. XML GENERATION
  let xml = `<?xml version="1.0" encoding="utf-8"?>\n`;
  xml += `<zone>\n`;
  xml += `  <short>${zone.name.charAt(0).toUpperCase() + zone.name.slice(1)}</short>\n`;
  xml += `  <description>${escapeXml(zone.desc)}</description>\n`;
  
  if (zone.target !== 'default') {
    xml += `  <target value="${zone.target}"/>\n`;
  }
  
  zone.services.forEach(s => {
    xml += `  <service name="${s}"/>\n`;
  });
  
  zone.customPorts.forEach(p => {
    xml += `  <port port="${p.port}" protocol="${p.protocol}"/>\n`;
  });
  
  if (zone.masquerade) {
    xml += `  <masquerade/>\n`;
  }
  
  zone.portForwards.forEach(fwd => {
    xml += `  <forward-port port="${fwd.port}" protocol="${fwd.protocol}"`;
    if (fwd.toport) xml += ` to-port="${fwd.toport}"`;
    if (fwd.toaddr) xml += ` to-addr="${fwd.toaddr}"`;
    xml += `/>\n`;
  });
  
  zone.richRules.forEach(rule => {
    xml += `  <rule`;
    if (rule.family) xml += ` family="${rule.family}"`;
    xml += `>\n`;
    
    if (rule.source) {
      const isMac = REGEX_MAC.test(rule.source);
      xml += `    <source ${isMac ? 'mac' : 'address'}="${rule.source}"/>\n`;
    }
    
    if (rule.dest) {
      xml += `    <destination address="${rule.dest}"/>\n`;
    }
    
    if (rule.elementType === 'service') {
      xml += `    <service name="${rule.elementVal}"/>\n`;
    } else if (rule.elementType === 'port') {
      const [p, proto] = rule.elementVal.split('/');
      xml += `    <port port="${p}" protocol="${proto}"/>\n`;
    } else if (rule.elementType === 'protocol') {
      xml += `    <protocol value="${rule.elementVal}"/>\n`;
    } else if (rule.elementType === 'masquerade') {
      xml += `    <masquerade/>\n`;
    } else if (rule.elementType === 'forward-port') {
      const match = rule.elementVal.match(/^([^/]+)\/([^/]+)->([^/]*)\/(.*)$/);
      if (match) {
        const [, p, proto, toport, toaddr] = match;
        xml += `    <forward-port port="${p}" protocol="${proto}"`;
        if (toport) xml += ` to-port="${toport}"`;
        if (toaddr) xml += ` to-addr="${toaddr}"`;
        xml += `/>\n`;
      }
    }
    
    if (rule.log) {
      xml += `    <log`;
      if (rule.logPrefix) xml += ` prefix="${rule.logPrefix}"`;
      if (rule.logLevel) xml += ` level="${rule.logLevel}"`;
      if (rule.logLimit) xml += ` limit value="${rule.logLimit}"`;
      xml += `/>\n`;
    }
    
    if (rule.limitVal) {
      xml += `    <limit value="${rule.limitVal}"/>\n`;
    }
    
    if (rule.action === 'accept') {
      xml += `    <accept/>\n`;
    } else if (rule.action === 'drop') {
      xml += `    <drop/>\n`;
    } else if (rule.action === 'reject') {
      if (rule.rejectType) {
        xml += `    <reject type="${rule.rejectType}"/>\n`;
      } else {
        xml += `    <reject/>\n`;
      }
    }
    
    xml += `  </rule>\n`;
  });
  
  xml += `</zone>\n`;
  
  xmlContainer.innerText = xml;
}

// Helpers
function escapeXml(unsafe) {
  return unsafe.replace(/[<>&'"]/g, function (c) {
    switch (c) {
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '&': return '&amp;';
      case '\'': return '&apos;';
      case '"': return '&quot;';
    }
  });
}

function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => {
    showToast("Successfully copied to clipboard!");
  }).catch(err => {
    alert("Could not copy text: " + err);
  });
}

function showToast(msg) {
  toastCopied.textContent = msg;
  toastCopied.classList.add('active');
  setTimeout(() => {
    toastCopied.classList.remove('active');
  }, 2000);
}

// Modal wizard controls
function openRichWizard() {
  // Reset fields
  rrFamily.value = '';
  rrAction.value = 'accept';
  rrRejectTypeWrapper.style.display = 'none';
  rrRejectType.value = '';
  rrSource.value = '';
  rrDest.value = '';
  rrElementType.value = 'none';
  rrLogEnable.checked = false;
  rrLogConfigWrapper.style.display = 'none';
  rrLogPrefix.value = '';
  rrLogLevel.value = '';
  rrLogLimit.value = '';
  rrLimitVal.value = '';
  
  // Hide element dynamic inputs
  rrElServiceGroup.style.display = 'none';
  rrElPortGroup.style.display = 'none';
  rrElProtoGroup.style.display = 'none';
  rrElForwardGroup.style.display = 'none';

  // Populate service select
  rrElService.innerHTML = '';
  RHEL_SERVICES.forEach(s => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = `${s.name} (${s.port})`;
    rrElService.appendChild(opt);
  });

  // Add invalid cleanups
  document.querySelectorAll('.modal-body .form-control').forEach(el => el.classList.remove('invalid'));

  richWizardModal.classList.add('active');
}

function closeRichWizard() {
  richWizardModal.classList.remove('active');
}

function saveRichRule() {
  const zone = zonesState[activeZoneId];
  
  // Validation checks
  let hasError = false;
  
  // Clean classes
  rrSource.classList.remove('invalid');
  rrDest.classList.remove('invalid');
  rrElPortVal.classList.remove('invalid');
  rrLimitVal.classList.remove('invalid');
  rrLogLimit.classList.remove('invalid');

  const srcVal = rrSource.value.trim();
  const destVal = rrDest.value.trim();
  const limitVal = rrLimitVal.value.trim();
  const logLimitVal = rrLogLimit.value.trim();

  // Validate address
  if (srcVal) {
    const isIp = REGEX_IP.test(srcVal);
    const isIpv6 = REGEX_IPV6.test(srcVal);
    const isMac = REGEX_MAC.test(srcVal);
    
    if (!isIp && !isIpv6 && !isMac) {
      rrSource.classList.add('invalid');
      hasError = true;
    }
  }

  if (destVal) {
    const isIp = REGEX_IP.test(destVal);
    const isIpv6 = REGEX_IPV6.test(destVal);
    
    if (!isIp && !isIpv6) {
      rrDest.classList.add('invalid');
      hasError = true;
    }
  }

  // Validate matched elements
  let elementVal = '';
  if (rrElementType.value === 'service') {
    elementVal = rrElService.value;
  } else if (rrElementType.value === 'port') {
    const pVal = rrElPortVal.value.trim();
    if (!pVal || !REGEX_PORT.test(pVal)) {
      rrElPortVal.classList.add('invalid');
      hasError = true;
    } else {
      elementVal = `${pVal}/${rrElPortProto.value}`;
    }
  } else if (rrElementType.value === 'protocol') {
    elementVal = rrElProto.value.trim();
    if (!elementVal) {
      rrElProto.classList.add('invalid');
      hasError = true;
    }
  } else if (rrElementType.value === 'forward-port') {
    const fp = rrElFwdPort.value.trim();
    const tp = rrElFwdToport.value.trim();
    const ta = rrElFwdToaddr.value.trim();
    const proto = rrElFwdProto.value;

    if (!fp || !/^\d+$/.test(fp)) {
      rrElFwdPort.classList.add('invalid');
      hasError = true;
    }
    if (tp && !/^\d+$/.test(tp)) {
      rrElFwdToport.classList.add('invalid');
      hasError = true;
    }
    if (ta && !REGEX_IP.test(ta)) {
      rrElFwdToaddr.classList.add('invalid');
      hasError = true;
    }
    
    // Store forward string as key mapping incomingPort/protocol->toport/toaddr
    elementVal = `${fp}/${proto}->${tp}/${ta}`;
  }

  // Rates
  if (limitVal && !REGEX_LIMIT.test(limitVal)) {
    rrLimitVal.classList.add('invalid');
    hasError = true;
  }

  if (rrLogEnable.checked && logLimitVal && !REGEX_LIMIT.test(logLimitVal)) {
    rrLogLimit.classList.add('invalid');
    hasError = true;
  }

  if (hasError) return;

  // Build rule record
  const rule = {
    id: 'rr-' + Date.now(),
    family: rrFamily.value,
    action: rrAction.value,
    rejectType: rrAction.value === 'reject' ? rrRejectType.value : '',
    source: srcVal,
    dest: destVal,
    elementType: rrElementType.value,
    elementVal: elementVal,
    log: rrLogEnable.checked,
    logPrefix: rrLogEnable.checked ? rrLogPrefix.value.trim() : '',
    logLevel: rrLogEnable.checked ? rrLogLevel.value : '',
    logLimit: rrLogEnable.checked ? logLimitVal : '',
    limitVal: limitVal
  };

  zone.richRules.push(rule);
  
  closeRichWizard();
  renderRichRules();
  renderOutputs();
  renderZones();
}

// Generate shell script exporter downloads
function exportShellScript() {
  const zone = zonesState[activeZoneId];
  
  let content = `#!/bin/bash
# ==============================================================================
# RHEL Firewalld Deployment Script
# Target Zone: ${zone.name}
# Description: Automatically generated by RHEL Firewalld & Rich Rule Designer
# Generated: ${new Date().toLocaleString()}
# ==============================================================================

# Ensure script is run as root
if [ "$EUID" -ne 0 ]; then
  echo "[-] ERROR: This script must be run with sudo or as root."
  exit 1
fi

echo "[+] Starting Firewalld Configuration for Zone: '${zone.name}'"

# Ensure Firewalld is running
systemctl enable --now firewalld &>/dev/null
if [ $? -ne 0 ]; then
  echo "[-] ERROR: Could not start firewalld service."
  exit 1
fi

# Set Zone default target policy
echo "[+] Setting default target target to '${zone.target}'"
firewall-cmd --permanent --zone=${zone.name} --set-target=${zone.target}

# IP Masquerading
`;

  if (zone.masquerade) {
    content += `echo "[+] Enabling IP Masquerading on zone"\n`;
    content += `firewall-cmd --permanent --zone=${zone.name} --add-masquerade\n`;
  } else {
    content += `echo "[+] Ensuring IP Masquerading is disabled"\n`;
    content += `firewall-cmd --permanent --zone=${zone.name} --remove-masquerade\n`;
  }

  // Clear existing settings in runtime or prompt notice
  content += `\n# --- Apply Active Services ---\n`;
  
  // Note: we just append the adds to keep the script additive and simple.
  zone.services.forEach(s => {
    content += `echo "[+] Allowing service '${s}'"\n`;
    content += `firewall-cmd --permanent --zone=${zone.name} --add-service=${s}\n`;
  });

  content += `\n# --- Apply Custom Allowed Ports ---\n`;
  zone.customPorts.forEach(p => {
    content += `echo "[+] Allowing port '${p.port}/${p.protocol}'"\n`;
    content += `firewall-cmd --permanent --zone=${zone.name} --add-port=${p.port}/${p.protocol}\n`;
  });

  content += `\n# --- Apply Port Forwards ---\n`;
  zone.portForwards.forEach(fwd => {
    let fwdArg = `port=${fwd.port}:proto=${fwd.protocol}`;
    if (fwd.toport) fwdArg += `:toport=${fwd.toport}`;
    if (fwd.toaddr) fwdArg += `:toaddr=${fwd.toaddr}`;
    content += `echo "[+] Forwarding incoming port ${fwd.port}/${fwd.protocol}"\n`;
    content += `firewall-cmd --permanent --zone=${zone.name} --add-forward-port=${fwdArg}\n`;
  });

  content += `\n# --- Apply Firewalld Rich Rules ---\n`;
  zone.richRules.forEach(rule => {
    const syntax = buildRichRuleString(rule);
    content += `echo "[+] Adding rich filter rule: ${rule.id}"\n`;
    content += `firewall-cmd --permanent --zone=${zone.name} --add-rich-rule='${syntax}'\n`;
  });

  content += `\n# --- Reload Database and Verification ---\n`;
  content += `echo "[+] Reloading firewalld configuration..."\n`;
  content += `firewall-cmd --reload\n\n`;
  content += `echo "[+] Configuration loaded successfully. Zone Details:"\n`;
  content += `firewall-cmd --zone=${zone.name} --list-all\n`;
  content += `echo "[+] Done!"\n`;

  // Create standard downloads anchor click
  const blob = new Blob([content], { type: 'text/x-shellscript;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.setAttribute("href", url);
  link.setAttribute("download", `apply-firewall-${zone.name}.sh`);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  
  showToast(`Downloaded apply-firewall-${zone.name}.sh`);
}

// Start app
window.addEventListener('DOMContentLoaded', init);

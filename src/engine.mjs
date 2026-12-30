export const EVENTS = [
  {
    id: "SPL-901",
    vendor: "Palo Alto",
    device: "PA-5220-US-WEST-01",
    layer: "L4 / L7",
    severity: "CRITICAL",
    title: "POS Payment Gateway Drops After Scheduled Policy Push",
    count: "1,842 drops / 5m",
    splQuery: `index=net_panos sourcetype=pan:traffic action=dropped dest_port=443 app="ssl"\n| stats count by src_zone, dest_ip, rule_name\n| where count > 250 | sort -count`,
    rawJson: `{\n  "vendor": "Palo Alto PAN-OS",\n  "device": "PA-5220-US-WEST-01",\n  "src_zone": "retail-pos-vlan40",\n  "dest_ip": "198.51.100.24",\n  "action": "deny",\n  "rule_name": "cleanup-deny-all",\n  "reason": "Rule #14 shadowed after change CHG004918"\n}`,
    remediation: `set rulebase security rules allow-pos-settlement move before cleanup-deny-all\ncommit description "Restore POS settlement priority before cleanup deny"`
  },
  {
    id: "SPL-902",
    vendor: "Fortinet",
    device: "FG-200F-STORE-418",
    layer: "L3 / IPsec",
    severity: "HIGH",
    title: "Branch SD-WAN Tunnel Flapping on Asymmetric MTU",
    count: "640 drops / 10m",
    splQuery: `index=net_fortinet subtype=vpn action=tunnel-down OR msg="*DPD*"\n| stats count values(remip) by devname, vpntunnel\n| where count >= 5`,
    rawJson: `{\n  "vendor": "Fortinet FortiGate",\n  "device": "FG-200F-STORE-418",\n  "tunnel": "HQ-IPSEC-PRIMARY",\n  "event": "DPD timeout + ICMP fragmentation needed",\n  "packet_loss_pct": 12.4\n}`,
    remediation: `config vpn ipsec phase1-interface\n  edit "HQ-IPSEC-PRIMARY"\n  set tcp-mss 1360\n  set dpd-retryinterval 5\nnext\nend`
  },
  {
    id: "SPL-903",
    vendor: "Cisco",
    device: "C9500-DIST-EAST-02",
    layer: "L2 / STP",
    severity: "MEDIUM",
    title: "CRC Input Errors Rising on Uplink TenGigabitEthernet1/0/24",
    count: "312 errors / 15m",
    splQuery: `index=net_cisco sourcetype=cisco:ios ("%SPANTREE%" OR "CRC" OR "err-disable")\n| stats count by host, interface | where count > 50`,
    rawJson: `{\n  "vendor": "Cisco Catalyst 9500",\n  "device": "C9500-DIST-EAST-02",\n  "interface": "TenGigabitEthernet1/0/24",\n  "crc_errors": 312,\n  "rx_power_dbm": -14.8\n}`,
    remediation: `# Automated pre-failover check: drain BGP/OSPF cost on Te1/0/24 and dispatch SFP+ optic replacement.`
  },
  {
    id: "SPL-904",
    vendor: "F5",
    device: "BIGIP-LTM-PROD-01",
    layer: "L7 / Pool",
    severity: "HIGH",
    title: "Checkout VIP Pool Member Marked Down on Health Monitor",
    count: "3/4 nodes up",
    splQuery: `index=net_f5 sourcetype=f5:bigip:ltm "Pool member" "down"\n| stats latest(_time) as last_seen by pool_name, member_ip`,
    rawJson: `{\n  "vendor": "F5 BIG-IP LTM",\n  "device": "BIGIP-LTM-PROD-01",\n  "pool": "pool_retail_checkout_443",\n  "member": "10.42.8.19:443",\n  "status": "DOWN (HTTP 503 health check)"\n}`,
    remediation: `tmsh modify ltm pool pool_retail_checkout_443 members modify { 10.42.8.19:443 { session user-disabled } }`
  }
];

export const AUDIT_TICKETS = [
  {
    id: "NET-401",
    device: "PA-5220 Retail Core",
    finding: "Shadowed deny rule dropping POS settlement TLS 1.3 traffic",
    layer: "L4 / L7",
    severity: "CRITICAL"
  },
  {
    id: "NET-402",
    device: "FortiGate 200F Store #418",
    finding: "IPsec Phase 2 DPD mismatch causing 12% packet drops",
    layer: "L3 / IPsec",
    severity: "HIGH"
  },
  {
    id: "NET-403",
    device: "F5 BIG-IP LTM Prod",
    finding: "SSL profile cipher fallback allows deprecated TLS 1.1",
    layer: "L7 / TLS",
    severity: "HIGH"
  }
];

export function hasPrototypePollutionKey(obj) {
  if (!obj || typeof obj !== "object") return false;
  for (const key of Object.keys(obj)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      return true;
    }
    if (typeof obj[key] === "object" && obj[key] !== null) {
      if (hasPrototypePollutionKey(obj[key])) return true;
    }
  }
  return false;
}

export function filterEvents(vendor = "ALL") {
  const safe = typeof vendor === "string" ? vendor.trim() : "ALL";
  const items = EVENTS.filter(
    (e) => safe.toUpperCase() === "ALL" || e.vendor.toLowerCase() === safe.toLowerCase()
  );
  return {
    metrics: {
      eventsScanned: 48920,
      proactiveDropsCaught: 3,
      configDriftsFlagged: 2,
      meanTriageTime: "< 4 min"
    },
    items
  };
}

export function analyzeFirewallDiff(preRaw, postRaw) {
  if (typeof preRaw !== "string" || typeof postRaw !== "string") {
    throw new Error("Both preConfig and postConfig must be strings.");
  }
  if (preRaw.length > 20000 || postRaw.length > 20000) {
    throw new Error("Config capture exceeds 20,000 character safety limit.");
  }

  const pre = preRaw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const post = postRaw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

  const added = post.filter((line) => !pre.includes(line));
  const removed = pre.filter((line) => !post.includes(line));
  const risks = [];

  added.forEach((line) => {
    if (/from any.*port any.*allow/i.test(line)) {
      risks.push("CRITICAL DRIFT: Over-permissive 'from any / port any / allow' rule introduced.");
    }
    if (/sha1|aes128/i.test(line)) {
      risks.push("COMPLIANCE DRIFT: Weakened IPsec cipher (SHA1/AES128) violates enterprise security baseline.");
    }
    if (/tcp-mss\s+1500/i.test(line)) {
      risks.push("PERFORMANCE DRIFT: MTU/MSS raised to 1500 will trigger IPsec fragmentation drops.");
    }
  });

  removed.forEach((line) => {
    if (/block-legacy-telnet|port\s+23.*deny/i.test(line)) {
      risks.push("COMPLIANCE DRIFT: Mandatory Telnet (port 23) deny rule was removed.");
    }
  });

  return {
    verdict: risks.length > 0 ? "ROLLBACK_ADVISED" : "APPROVED",
    riskCount: risks.length,
    risks,
    added,
    removed
  };
}

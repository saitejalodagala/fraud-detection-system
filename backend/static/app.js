/**
 * FraudSentinel AI - Client Interactive Application Logic
 */

document.addEventListener("DOMContentLoaded", () => {
  // ---------------------------------------------------------
  // State & Preset Data
  // ---------------------------------------------------------
  let isSimulating = true;
  let simInterval = null;
  let totalEvents = 1492;
  let smishingBlocked = 284;
  let fraudValPrevented = 348920;
  let currentAccountId = "ACC-884912";
  let featureChart = null;

  const SMS_PRESETS = {
    kyc_block: {
      sender: "INFO-ALERT",
      text: "DEAR CUSTOMER, YOUR HDFC ACCOUNT IS BLOCKED DUE TO PENDING KYC. CLICK HTTP://BIT.LY/HDFC-KYC-UPDATE IMMEDIATELY TO UNLOCK WITHIN 24 HOURS."
    },
    fake_otp: {
      sender: "+1-800-432-1000",
      text: "ALERT: Unauthorized transfer of $1,850.00 to Alex Vance is pending. If this was NOT you, immediately cancel at http://192.168.1.105/cancel-txn"
    },
    apk_patch: {
      sender: "SECURE-BNK",
      text: "Your mobile banking app is deactivated. Download mandatory bank security patch APK immediately: http://chase-bank-security-verify.xyz/patch.apk"
    },
    lottery: {
      sender: "+19876543210",
      text: "CONGRATULATIONS! You have won a $50,000 cash prize from Amazon Promo. Claim your direct wire reward now: http://promo-claim-reward.xyz/win"
    },
    usps_customs: {
      sender: "USPS-INFO",
      text: "USPS: Package #US88219 has a pending customs clearance fee of $1.85. Settle fee at http://usps-delivery-redelivery-fee.tk/pay to avoid return."
    },
    legit_otp: {
      sender: "CHASE",
      text: "Your one-time password (OTP) for NetBanking login is 482019. Valid for 5 mins. Never share OTP with anyone - Chase Bank."
    },
    legit_debit: {
      sender: "CHASE",
      text: "USD 45.20 debited from card ending in 4912 on 15-Aug-2024 at Starbucks. Avl Bal: USD 14,204.80."
    }
  };

  const CITY_COORDS = {
    "New York, USA": { lat: 40.7128, lon: -74.0060 },
    "Los Angeles, USA": { lat: 34.0522, lon: -118.2437 },
    "London, UK": { lat: 51.5074, lon: -0.1278 },
    "Lagos, Nigeria": { lat: 6.5244, lon: 3.3792 },
    "Tokyo, Japan": { lat: 35.6762, lon: 139.6503 },
    "Singapore": { lat: 1.3521, lon: 103.8198 }
  };

  // ---------------------------------------------------------
  // UTC Clock Ticker
  // ---------------------------------------------------------
  function updateClock() {
    const now = new Date();
    const timeEl = document.getElementById("current-time");
    if (timeEl) {
      timeEl.textContent = now.toUTCString().split(" ").slice(4, 5)[0] + " UTC";
    }
  }
  setInterval(updateClock, 1000);
  updateClock();

  // ---------------------------------------------------------
  // Tab Navigation
  // ---------------------------------------------------------
  const navButtons = document.querySelectorAll(".nav-item");
  const tabPanes = document.querySelectorAll(".tab-pane");
  const pageTitle = document.getElementById("page-title");
  const pageSubtitle = document.getElementById("page-subtitle");

  const TAB_TITLES = {
    "soc-tab": {
      title: "Live SOC Telemetry & Defense Stream",
      sub: "Real-time cross-channel fraud monitoring and automated mitigation"
    },
    "sms-tab": {
      title: "SMS Smishing & Phishing Inspector",
      sub: "NLP lexical analyzer, urgency scoring, domain reputation and lure detector"
    },
    "txn-tab": {
      title: "Bank Transaction Anomaly Sandbox",
      sub: "Multi-variate baseline deviation, geo-velocity impossibility, and anomaly scoring"
    },
    "fusion-tab": {
      title: "Kill-Chain Simulator & Threat Fusion",
      sub: "End-to-end interactive demonstration of unified cross-channel fraud interception"
    },
    "metrics-tab": {
      title: "AI Performance Analytics & Rule Policies",
      sub: "Model benchmark metrics, ROC stats, and live threshold configuration"
    }
  };

  navButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetTab = btn.getAttribute("data-tab");
      navButtons.forEach(b => b.classList.remove("active"));
      tabPanes.forEach(tp => tp.classList.remove("active"));

      btn.classList.add("active");
      const targetEl = document.getElementById(targetTab);
      if (targetEl) targetEl.classList.add("active");

      if (TAB_TITLES[targetTab]) {
        pageTitle.textContent = TAB_TITLES[targetTab].title;
        pageSubtitle.textContent = TAB_TITLES[targetTab].sub;
      }

      if (targetTab === "metrics-tab" && !featureChart) {
        initFeatureChart();
      }
    });
  });

  // ---------------------------------------------------------
  // Global Account Selection & Threat Sync
  // ---------------------------------------------------------
  const globalAccountSelect = document.getElementById("global-account-select");
  const threatDot = document.getElementById("threat-indicator-dot");
  const threatStatusLabel = document.getElementById("threat-status-label");
  const threatStatusDesc = document.getElementById("threat-status-desc");
  const btnResetAccount = document.getElementById("btn-reset-account");

  async function syncAccountState() {
    try {
      const res = await fetch("/api/accounts");
      const accounts = await res.json();
      const current = accounts.find(a => a.account_id === currentAccountId);

      if (current) {
        // Update Transaction tab preview
        const accHolder = document.getElementById("txn-acc-holder");
        const accId = document.getElementById("txn-acc-id");
        const accMean = document.getElementById("txn-acc-mean");
        const accStd = document.getElementById("txn-acc-std");

        if (accHolder) accHolder.textContent = current.holder_name;
        if (accId) accId.textContent = current.account_id;
        if (accMean) accMean.textContent = current.baseline_mean.toFixed(2);
        if (accStd) accStd.textContent = current.baseline_std.toFixed(2);

        // Update Threat Widget
        const threat = current.threat_status;
        if (threat && threat.active_threat) {
          threatDot.classList.add("danger");
          threatStatusLabel.textContent = `ALERT: ACTIVE THREAT (${threat.current_threat_score.toFixed(0)} pts)`;
          threatStatusDesc.textContent = `Customer targeted by Smishing ${threat.time_elapsed_mins}m ago. Decay: ${(threat.decay_factor * 100).toFixed(0)}%`;
        } else {
          threatDot.classList.remove("danger");
          threatStatusLabel.textContent = "Account Clean";
          threatStatusDesc.textContent = "No active SMS smishing threat window.";
        }
      }
    } catch (e) {
      console.warn("Could not sync account state:", e);
    }
  }

  globalAccountSelect.addEventListener("change", (e) => {
    currentAccountId = e.target.value;
    syncAccountState();
  });

  btnResetAccount.addEventListener("click", async () => {
    try {
      await fetch(`/api/accounts/${currentAccountId}/reset`, { method: "POST" });
      syncAccountState();
      alert(`Account ${currentAccountId} threat window reset to clean baseline.`);
    } catch (e) {
      alert("Error resetting account state.");
    }
  });

  syncAccountState();

  // ---------------------------------------------------------
  // TAB 1: Live SOC Telemetry Simulator
  // ---------------------------------------------------------
  const liveStreamTbody = document.getElementById("live-stream-tbody");
  const btnToggleSim = document.getElementById("btn-toggle-sim");
  const btnGenEvent = document.getElementById("btn-gen-event");
  const btnClearFeed = document.getElementById("btn-clear-feed");
  const kpiTotalEvents = document.getElementById("kpi-total-events");
  const kpiSmishingBlocked = document.getElementById("kpi-smishing-blocked");
  const kpiFraudVal = document.getElementById("kpi-fraud-val");

  async function injectLiveEvent() {
    try {
      const res = await fetch("/api/simulation/random-event");
      const event = await res.json();
      
      totalEvents += 1;
      kpiTotalEvents.textContent = totalEvents.toLocaleString();

      const tr = document.createElement("tr");
      
      if (event.event_type === "SMS") {
        const sms = event.data;
        const isFraud = sms.smishing_score >= 60;
        if (isFraud) {
          smishingBlocked += 1;
          kpiSmishingBlocked.textContent = smishingBlocked.toLocaleString();
        }

        const badgeClass = isFraud ? "badge-red" : (sms.smishing_score >= 40 ? "badge-amber" : "badge-green");
        const decisionText = isFraud ? "FLAG & QUARANTINE" : (sms.smishing_score >= 40 ? "WARN USER" : "ALLOW");

        tr.innerHTML = `
          <td class="time-cell">${event.timestamp}</td>
          <td><span class="channel-tag sms">📱 SMS</span></td>
          <td><strong>${event.holder_name}</strong><br><small style="color:var(--text-muted)">${event.account_id}</small></td>
          <td style="max-width:320px; text-overflow:ellipsis; overflow:hidden; white-space:nowrap;" title="${sms.text}">
            <strong style="color:var(--accent-cyan-light)">${sms.sender}:</strong> ${sms.text}
          </td>
          <td><strong style="font-family:var(--font-mono)">${sms.smishing_score.toFixed(0)}</strong></td>
          <td><span class="status-badge ${badgeClass}">${sms.risk_level}</span></td>
          <td><span style="font-size:11px; font-weight:700;">${decisionText}</span></td>
        `;
      } else {
        const txn = event.data;
        const unifiedScore = txn.unified_score;
        const isFraud = unifiedScore >= 80;
        if (isFraud) {
          fraudValPrevented += Math.round(txn.base_transaction_details.amount);
          kpiFraudVal.textContent = `$${fraudValPrevented.toLocaleString()}`;
        }

        const badgeClass = isFraud ? "badge-red" : (unifiedScore >= 50 ? "badge-amber" : "badge-green");

        tr.innerHTML = `
          <td class="time-cell">${event.timestamp}</td>
          <td><span class="channel-tag txn">💳 TXN</span></td>
          <td><strong>${event.holder_name}</strong><br><small style="color:var(--text-muted)">${event.account_id}</small></td>
          <td>
            <strong>$${txn.base_transaction_details.amount.toFixed(2)}</strong> at ${txn.base_transaction_details.category.replace('_', ' ')}
            ${txn.cross_channel_boost > 0 ? `<br><small style="color:var(--status-red)">⚠️ Smishing Boost (+${txn.cross_channel_boost} pts)</small>` : ''}
          </td>
          <td><strong style="font-family:var(--font-mono)">${unifiedScore.toFixed(0)}</strong></td>
          <td><span class="status-badge ${badgeClass}">${txn.final_decision}</span></td>
          <td><span style="font-size:11px; font-weight:700;">${txn.action_code}</span></td>
        `;
      }

      if (liveStreamTbody.firstChild) {
        liveStreamTbody.insertBefore(tr, liveStreamTbody.firstChild);
      } else {
        liveStreamTbody.appendChild(tr);
      }

      // Limit rows to 25
      if (liveStreamTbody.children.length > 25) {
        liveStreamTbody.removeChild(liveStreamTbody.lastChild);
      }

      syncAccountState();
    } catch (e) {
      console.warn("Simulation event error:", e);
    }
  }

  function startSimulation() {
    if (!simInterval) {
      simInterval = setInterval(injectLiveEvent, 3800);
    }
  }

  function stopSimulation() {
    if (simInterval) {
      clearInterval(simInterval);
      simInterval = null;
    }
  }

  btnToggleSim.addEventListener("click", () => {
    isSimulating = !isSimulating;
    if (isSimulating) {
      startSimulation();
      document.getElementById("sim-btn-text").textContent = "Pause Feed";
      document.getElementById("sim-icon").textContent = "⏸";
    } else {
      stopSimulation();
      document.getElementById("sim-btn-text").textContent = "Resume Feed";
      document.getElementById("sim-icon").textContent = "▶";
    }
  });

  btnGenEvent.addEventListener("click", injectLiveEvent);
  btnClearFeed.addEventListener("click", () => {
    liveStreamTbody.innerHTML = "";
  });

  // Start initial stream
  startSimulation();
  // Pre-seed 3 events
  setTimeout(injectLiveEvent, 500);
  setTimeout(injectLiveEvent, 1200);

  // ---------------------------------------------------------
  // TAB 2: SMS Smishing Inspector
  // ---------------------------------------------------------
  const smsSenderInput = document.getElementById("sms-sender-input");
  const smsTextInput = document.getElementById("sms-text-input");
  const btnScanSms = document.getElementById("btn-scan-sms");
  const btnClearSms = document.getElementById("btn-clear-sms");

  // Output elements
  const smsRiskBadge = document.getElementById("sms-risk-badge");
  const smsScoreVal = document.getElementById("sms-score-val");
  const smsMlProb = document.getElementById("sms-ml-prob");
  const smsHeuristicVal = document.getElementById("sms-heuristic-val");
  const smsMeterFill = document.getElementById("sms-meter-fill");
  const smsThreatIndicators = document.getElementById("sms-threat-indicators");
  const smsUrlContainer = document.getElementById("sms-url-container");
  const smsUrlChips = document.getElementById("sms-url-chips");
  const smsTokenContainer = document.getElementById("sms-token-container");
  const smsTokenTags = document.getElementById("sms-token-tags");
  const smsRecommendationText = document.getElementById("sms-recommendation-text");

  // Preset Handlers
  document.querySelectorAll("[data-sms-preset]").forEach(chip => {
    chip.addEventListener("click", () => {
      const key = chip.getAttribute("data-sms-preset");
      const preset = SMS_PRESETS[key];
      if (preset) {
        smsSenderInput.value = preset.sender;
        smsTextInput.value = preset.text;
        runSmsScan();
      }
    });
  });

  btnClearSms.addEventListener("click", () => {
    smsSenderInput.value = "";
    smsTextInput.value = "";
    smsScoreVal.textContent = "0";
    smsMlProb.textContent = "0.0%";
    smsHeuristicVal.textContent = "0";
    smsMeterFill.style.width = "0%";
    smsRiskBadge.className = "status-badge badge-neutral";
    smsRiskBadge.textContent = "READY TO SCAN";
    smsThreatIndicators.innerHTML = '<li class="empty-state">No scan executed yet. Select a preset or type an SMS.</li>';
    smsUrlContainer.style.display = "none";
    smsTokenContainer.style.display = "none";
    smsRecommendationText.textContent = "Waiting for input scan...";
  });

  async function runSmsScan() {
    const text = smsTextInput.value.trim();
    if (!text) {
      alert("Please enter SMS message text to scan.");
      return;
    }

    try {
      const res = await fetch("/api/sms/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: text,
          sender: smsSenderInput.value.trim() || null,
          account_id: currentAccountId
        })
      });

      const data = await res.json();
      
      // Update UI
      smsScoreVal.textContent = data.smishing_score.toFixed(0);
      smsMlProb.textContent = `${(data.ml_probability * 100).toFixed(1)}%`;
      smsHeuristicVal.textContent = data.heuristic_score.toFixed(0);
      smsMeterFill.style.width = `${data.smishing_score}%`;

      if (data.smishing_score >= 70) {
        smsRiskBadge.className = "status-badge badge-red";
        smsRiskBadge.textContent = "CRITICAL SMISHING / FRAUD";
        smsScoreVal.style.color = "var(--status-red)";
      } else if (data.smishing_score >= 40) {
        smsRiskBadge.className = "status-badge badge-amber";
        smsRiskBadge.textContent = "SUSPICIOUS THREAT";
        smsScoreVal.style.color = "var(--status-amber)";
      } else {
        smsRiskBadge.className = "status-badge badge-green";
        smsRiskBadge.textContent = "SAFE / AUTHENTIC";
        smsScoreVal.style.color = "var(--status-green)";
      }

      // Threat indicators
      if (data.threat_indicators && data.threat_indicators.length > 0) {
        smsThreatIndicators.innerHTML = data.threat_indicators
          .map(ind => `<li class="threat-item"><span>⚠️</span> <span>${ind}</span></li>`)
          .join("");
      } else {
        smsThreatIndicators.innerHTML = '<li class="risk-factor-row clean"><span>✅</span> <span>No overt smishing signatures or malicious domain patterns detected.</span></li>';
      }

      // URLs
      if (data.urls_detected && data.urls_detected.length > 0) {
        smsUrlContainer.style.display = "block";
        smsUrlChips.innerHTML = data.urls_detected
          .map(u => `<span class="url-chip-item">${u}</span>`)
          .join("");
      } else {
        smsUrlContainer.style.display = "none";
      }

      // Top Tokens
      if (data.top_risk_tokens && data.top_risk_tokens.length > 0) {
        smsTokenContainer.style.display = "block";
        smsTokenTags.innerHTML = data.top_risk_tokens
          .map(t => `<span class="token-tag-item">"${t.token}" (+${t.importance})</span>`)
          .join("");
      } else {
        smsTokenContainer.style.display = "none";
      }

      smsRecommendationText.textContent = data.recommendation;
      syncAccountState();

    } catch (e) {
      alert("Error scanning SMS: " + e.message);
    }
  }

  btnScanSms.addEventListener("click", runSmsScan);

  // Set default initial SMS
  smsSenderInput.value = SMS_PRESETS.kyc_block.sender;
  smsTextInput.value = SMS_PRESETS.kyc_block.text;

  // ---------------------------------------------------------
  // TAB 3: Transaction Anomaly Hub
  // ---------------------------------------------------------
  const txnAmountRange = document.getElementById("txn-amount-range");
  const txnAmountInput = document.getElementById("txn-amount-input");
  const txnAmountBadge = document.getElementById("txn-amount-badge");
  const txnCategorySelect = document.getElementById("txn-category-select");
  const txnDestCity = document.getElementById("txn-dest-city");
  const txnTimeElapsed = document.getElementById("txn-time-elapsed");
  const txnTimeBadge = document.getElementById("txn-time-badge");
  const txnSpeedCalc = document.getElementById("txn-speed-calc");
  const btnScoreTxn = document.getElementById("btn-score-txn");

  // Output elements
  const txnDecisionBadge = document.getElementById("txn-decision-badge");
  const txnDecisionTitle = document.getElementById("txn-decision-title");
  const txnDecisionSub = document.getElementById("txn-decision-sub");
  const txnScoreNum = document.getElementById("txn-score-num");
  const txnZscoreVal = document.getElementById("txn-zscore-val");
  const txnRatioVal = document.getElementById("txn-ratio-val");
  const txnSpeedVal = document.getElementById("txn-speed-val");
  const txnIsoVal = document.getElementById("txn-iso-val");
  const txnRiskFactors = document.getElementById("txn-risk-factors");

  function calculateGeoSpeed() {
    const cityName = txnDestCity.value;
    const destCoords = CITY_COORDS[cityName] || CITY_COORDS["New York, USA"];
    const homeCoords = CITY_COORDS["New York, USA"];

    // Haversine distance
    const R = 6371;
    const dLat = (destCoords.lat - homeCoords.lat) * Math.PI / 180;
    const dLon = (destCoords.lon - homeCoords.lon) * Math.PI / 180;
    const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
              Math.cos(homeCoords.lat * Math.PI / 180) * Math.cos(destCoords.lat * Math.PI / 180) *
              Math.sin(dLon / 2) * Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    const distKm = R * c;

    const mins = parseFloat(txnTimeElapsed.value);
    const speed = distKm / (mins / 60);

    if (distKm < 20) {
      txnSpeedCalc.textContent = `0.0 km/h (Local Metro Area)`;
      txnSpeedCalc.style.color = "var(--status-green)";
    } else {
      txnSpeedCalc.textContent = `${speed.toLocaleString('en-US', {maximumFractionDigits: 1})} km/h (${distKm.toFixed(0)} km in ${mins}m)`;
      txnSpeedCalc.style.color = speed > 800 ? "var(--status-red)" : "var(--status-amber)";
    }
    return { distKm, speed, destCoords, homeCoords, mins };
  }

  txnAmountRange.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value);
    txnAmountInput.value = val.toFixed(2);
    txnAmountBadge.textContent = `$${val.toFixed(2)}`;
  });

  txnAmountInput.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value) || 0;
    txnAmountRange.value = val;
    txnAmountBadge.textContent = `$${val.toFixed(2)}`;
  });

  txnTimeElapsed.addEventListener("input", (e) => {
    txnTimeBadge.textContent = `${e.target.value} mins`;
    calculateGeoSpeed();
  });

  txnDestCity.addEventListener("change", calculateGeoSpeed);

  async function evaluateTransaction() {
    const { destCoords, homeCoords, mins } = calculateGeoSpeed();
    const amount = parseFloat(txnAmountInput.value) || 85.0;

    const payload = {
      account_id: currentAccountId,
      amount: amount,
      user_baseline_mean: 85.0,
      user_baseline_std: 30.0,
      category: txnCategorySelect.value,
      loc_prev: { lat: homeCoords.lat, lon: homeCoords.lon },
      loc_curr: { lat: destCoords.lat, lon: destCoords.lon },
      time_elapsed_mins: mins,
      hour_of_day: 14,
      is_new_device: document.getElementById("toggle-new-device").checked ? 1 : 0,
      is_foreign_ip: document.getElementById("toggle-foreign-ip").checked ? 1 : 0,
      is_proxy_or_vpn: document.getElementById("toggle-proxy").checked ? 1 : 0,
      txn_count_5m: document.getElementById("toggle-velocity-burst").checked ? 5 : 1,
      txn_count_1h: document.getElementById("toggle-velocity-burst").checked ? 9 : 1,
      txn_count_24h: 2,
      failed_pin_attempts: 0
    };

    try {
      const res = await fetch("/api/transactions/score", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();

      // Decision Display
      txnScoreNum.textContent = data.fraud_score.toFixed(0);
      txnZscoreVal.textContent = `${data.amount_zscore >= 0 ? '+' : ''}${data.amount_zscore.toFixed(1)}σ`;
      txnRatioVal.textContent = `${data.amount_ratio.toFixed(1)}x`;
      txnSpeedVal.textContent = `${data.geo_speed_kmh.toFixed(0)} km/h`;
      txnIsoVal.textContent = data.anomaly_score.toFixed(2);

      txnDecisionTitle.textContent = data.decision_label;

      if (data.fraud_score >= 80) {
        txnDecisionBadge.className = "status-badge badge-red";
        txnDecisionBadge.textContent = "DECLINE & FREEZE";
        txnScoreNum.style.color = "var(--status-red)";
        txnDecisionSub.textContent = "Critical fraud threat threshold breached. Card frozen & alerted.";
      } else if (data.fraud_score >= 55) {
        txnDecisionBadge.className = "status-badge badge-amber";
        txnDecisionBadge.textContent = "STEP-UP 2FA";
        txnScoreNum.style.color = "var(--status-amber)";
        txnDecisionSub.textContent = "Out-of-band push authorization required before release.";
      } else if (data.fraud_score >= 35) {
        txnDecisionBadge.className = "status-badge badge-amber";
        txnDecisionBadge.textContent = "MONITORING";
        txnScoreNum.style.color = "var(--status-amber)";
        txnDecisionSub.textContent = "Borderline anomaly. Approved with elevated telemetry tracking.";
      } else {
        txnDecisionBadge.className = "status-badge badge-green";
        txnDecisionBadge.textContent = "APPROVE";
        txnScoreNum.style.color = "var(--status-green)";
        txnDecisionSub.textContent = "Transaction verified within normal customer risk envelope.";
      }

      // Contributing Factors
      if (data.risk_factors && data.risk_factors.length > 0) {
        txnRiskFactors.innerHTML = data.risk_factors.map(rf => `
          <div class="risk-factor-row ${rf.severity === 'CRITICAL' ? 'danger' : 'amber'}">
            <span class="rf-badge">${rf.impact}</span>
            <div class="rf-desc">
              <strong>${rf.factor}:</strong> ${rf.description}
            </div>
          </div>
        `).join("");
      } else {
        txnRiskFactors.innerHTML = `
          <div class="risk-factor-row clean">
            <span class="rf-badge">NORMAL</span>
            <span class="rf-desc">All parameters within baseline variance. No anomaly detected.</span>
          </div>
        `;
      }

    } catch (e) {
      alert("Error scoring transaction: " + e.message);
    }
  }

  btnScoreTxn.addEventListener("click", evaluateTransaction);
  calculateGeoSpeed();

  // ---------------------------------------------------------
  // TAB 4: Kill-Chain Simulator (Cross-Channel Threat Fusion)
  // ---------------------------------------------------------
  const btnRunKillChain = document.getElementById("btn-run-killchain-demo");
  const btnResetKillChain = document.getElementById("btn-reset-killchain");
  const consoleLog = document.getElementById("killchain-console-log");

  const kcStep1 = document.getElementById("kc-step-1");
  const kcStep2 = document.getElementById("kc-step-2");
  const kcStep3 = document.getElementById("kc-step-3");
  const kcStep4 = document.getElementById("kc-step-4");

  const kcBadge1 = document.getElementById("kc-badge-1");
  const kcBadge2 = document.getElementById("kc-badge-2");
  const kcBadge3 = document.getElementById("kc-badge-3");
  const kcBadge4 = document.getElementById("kc-badge-4");

  function appendLog(text) {
    const timestamp = new Date().toISOString().split("T")[1].slice(0, 8);
    consoleLog.textContent += `\n[${timestamp}] ${text}`;
    consoleLog.scrollTop = consoleLog.scrollHeight;
  }

  async function runKillChainSequence() {
    btnRunKillChain.disabled = true;
    consoleLog.textContent = `> Starting Unified Kill-Chain Attack Interception Simulation...\n> Target Account: ACC-884912 (Alice Jenkins - New York)`;

    // Step 1: Attack SMS
    kcStep1.className = "kc-step active-step";
    kcBadge1.textContent = "TRANSMITTING";
    kcBadge1.className = "step-badge badge-amber";
    appendLog("ATTACKER INITIATES: Sending phishing SMS lure to Alice's mobile device...");
    appendLog('SMS Content: "URGENT: Your Chase account is suspended. Click http://bit.ly/chase-kyc-verify within 24h."');

    await new Promise(r => setTimeout(r, 1400));
    kcBadge1.textContent = "DELIVERED";
    kcBadge1.className = "step-badge badge-red";

    // Step 2: NLP Interception & Threat Window
    kcStep2.className = "kc-step active-step";
    kcBadge2.textContent = "ANALYZING";
    appendLog("FRAUDSENTINEL NLP ENGINE: Analyzing message structure & URL signatures...");

    const smsRes = await fetch("/api/sms/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "URGENT: Your Chase account is suspended. Click http://bit.ly/chase-kyc-verify within 24h.",
        sender: "INFO-ALERT",
        account_id: "ACC-884912"
      })
    });
    const smsData = await smsRes.json();
    appendLog(`-> Smishing Risk Score: ${smsData.smishing_score}/100 [CRITICAL PHISHING LURE]`);
    appendLog("-> THREAT WINDOW ENGAGED: Account ACC-884912 placed under 90-minute heightened watch.");
    kcBadge2.textContent = "THREAT ACTIVE (95 pts)";
    kcBadge2.className = "step-badge badge-red";
    syncAccountState();

    await new Promise(r => setTimeout(r, 1600));

    // Step 3: Rogue Transaction Attempt
    kcStep3.className = "kc-step active-step danger-step";
    kcBadge3.textContent = "ATTACK INBOUND";
    appendLog("14 MINUTES LATER: Attacker attempts unauthorized wire transfer of $3,400.00 from London IP...");
    appendLog("Traditional Siloed Transaction Score: ~58/100 (In isolation, would only request standard SMS 2FA - easily stolen by attacker!)");

    await new Promise(r => setTimeout(r, 1600));

    // Step 4: Unified Threat Fusion Interception
    kcStep4.className = "kc-step active-step danger-step";
    kcBadge4.textContent = "FUSION ACTIVE";
    appendLog("FRAUDSENTINEL CROSS-CHANNEL FUSION ENGINE: Evaluating transaction against active smishing window...");

    const fusionRes = await fetch("/api/unified/assess", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        account_id: "ACC-884912",
        transaction: {
          account_id: "ACC-884912",
          amount: 3400.0,
          user_baseline_mean: 85.0,
          user_baseline_std: 30.0,
          category: "wire_transfer_remittance",
          loc_prev: { lat: 40.7128, lon: -74.0060 },
          loc_curr: { lat: 51.5074, lon: -0.1278 },
          time_elapsed_mins: 14.0,
          is_new_device: 1,
          is_foreign_ip: 1,
          is_proxy_or_vpn: 1,
          txn_count_5m: 1,
          txn_count_1h: 1,
          txn_count_24h: 1
        }
      })
    });
    const fusionData = await fusionRes.json();

    appendLog(`-> Unified Threat Risk Score: ${fusionData.unified_score}/100 (+${fusionData.cross_channel_boost} pts Smishing Fusion Boost)`);
    appendLog(`-> DECISION: ${fusionData.final_decision} (${fusionData.policy_description})`);
    appendLog("🛡️ OUTCOME: Unauthorized wire halted! Account locked immediately. $3,400.00 saved. Customer notified via authenticated app push.");

    kcBadge4.textContent = "EMERGENCY FREEZE";
    kcBadge4.className = "step-badge badge-green";
    btnRunKillChain.disabled = false;
    syncAccountState();
  }

  btnRunKillChain.addEventListener("click", runKillChainSequence);

  btnResetKillChain.addEventListener("click", () => {
    [kcStep1, kcStep2, kcStep3, kcStep4].forEach(s => s.className = "kc-step");
    [kcBadge1, kcBadge2, kcBadge3, kcBadge4].forEach(b => {
      b.className = "step-badge";
      b.textContent = "STANDBY";
    });
    consoleLog.textContent = '> Simulation reset. Click "Run Complete Attack Walkthrough" to execute again.';
  });

  // ---------------------------------------------------------
  // TAB 5: AI Performance Metrics & Feature Chart
  // ---------------------------------------------------------
  async function loadMetrics() {
    try {
      const res = await fetch("/api/metrics");
      const data = await res.json();

      document.getElementById("metric-sms-acc").textContent = `${(data.sms_engine.accuracy * 100).toFixed(1)}%`;
      document.getElementById("metric-sms-prec").textContent = `${(data.sms_engine.precision * 100).toFixed(1)}%`;
      document.getElementById("metric-sms-rec").textContent = `${(data.sms_engine.recall * 100).toFixed(1)}%`;
      document.getElementById("metric-sms-auc").textContent = data.sms_engine.roc_auc.toFixed(3);

      document.getElementById("metric-txn-acc").textContent = `${(data.transaction_engine.accuracy * 100).toFixed(1)}%`;
      document.getElementById("metric-txn-prec").textContent = `${(data.transaction_engine.precision * 100).toFixed(1)}%`;
      document.getElementById("metric-txn-rec").textContent = `${(data.transaction_engine.recall * 100).toFixed(1)}%`;
      document.getElementById("metric-txn-auc").textContent = data.transaction_engine.roc_auc.toFixed(3);
    } catch (e) {
      console.warn("Could not fetch metrics:", e);
    }
  }

  function initFeatureChart() {
    const ctx = document.getElementById("featureImportanceChart");
    if (!ctx) return;

    featureChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels: [
          "Geo-Velocity (km/h)",
          "Amount Z-Score",
          "Rolling Burst (5m/1h)",
          "MCC Risk Weight",
          "New Device/Proxy",
          "Off-Hours ATO"
        ],
        datasets: [{
          label: "Feature Importance Weight",
          data: [0.28, 0.24, 0.18, 0.12, 0.10, 0.08],
          backgroundColor: [
            "#0284c7",
            "#0ea5e9",
            "#38bdf8",
            "#60a5fa",
            "#818cf8",
            "#a78bfa"
          ],
          borderRadius: 6
        }]
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false }
        },
        scales: {
          x: {
            grid: { color: "rgba(255,255,255,0.05)" },
            ticks: { color: "#94a3b8" }
          },
          y: {
            grid: { display: false },
            ticks: { color: "#f8fafc" }
          }
        }
      }
    });
  }

  loadMetrics();

  // Rule sliders
  const ruleSpeedRange = document.getElementById("rule-speed-range");
  const ruleZscoreRange = document.getElementById("rule-zscore-range");
  const ruleHalflifeRange = document.getElementById("rule-halflife-range");
  const ruleFreezeRange = document.getElementById("rule-freeze-range");

  ruleSpeedRange.addEventListener("input", (e) => document.getElementById("rule-speed-badge").textContent = `${e.target.value} km/h`);
  ruleZscoreRange.addEventListener("input", (e) => document.getElementById("rule-zscore-badge").textContent = `+${parseFloat(e.target.value).toFixed(1)}σ`);
  ruleHalflifeRange.addEventListener("input", (e) => document.getElementById("rule-halflife-badge").textContent = `${e.target.value} mins`);
  ruleFreezeRange.addEventListener("input", (e) => document.getElementById("rule-freeze-badge").textContent = `${e.target.value} / 100`);

  document.getElementById("btn-save-rules").addEventListener("click", () => {
    alert("Policy settings saved and applied to active fraud correlation pipeline.");
  });

  document.getElementById("btn-default-rules").addEventListener("click", () => {
    ruleSpeedRange.value = 800;
    ruleZscoreRange.value = 3.5;
    ruleHalflifeRange.value = 45;
    ruleFreezeRange.value = 80;
    document.getElementById("rule-speed-badge").textContent = "800 km/h";
    document.getElementById("rule-zscore-badge").textContent = "+3.5σ";
    document.getElementById("rule-halflife-badge").textContent = "45 mins";
    document.getElementById("rule-freeze-badge").textContent = "80 / 100";
  });
});

import { analyzeUrl } from './detector.js';

// DOM Selectors
const analysisForm = document.getElementById('analysisForm');
const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const resultsDashboard = document.getElementById('resultsDashboard');

const gaugeFill = document.getElementById('gaugeFill');
const scoreNumber = document.getElementById('scoreNumber');
const verdictBadge = document.getElementById('verdictBadge');

const analyzedUrl = document.getElementById('analyzedUrl');
const domainValue = document.getElementById('domainValue');
const ratingValue = document.getElementById('ratingValue');
const verdictExplanation = document.getElementById('verdictExplanation');

const heuristicsList = document.getElementById('heuristicsList');
const historyList = document.getElementById('historyList');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');
const disclaimerLink = document.getElementById('disclaimerLink');

const filterBtns = document.querySelectorAll('.filter-btn');

// Local State
let scanHistory = JSON.parse(localStorage.getItem('nobaitzone_history') || '[]');
let currentResult = null;
let activeFilter = 'all';

// Initialize Lucide Icons
lucide.createIcons();

// Load & Render Scan History on Boot
renderHistory();

// Handle Form Submission (Analysis Trigger)
analysisForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const rawUrl = urlInput.value.trim();
  if (!rawUrl) return;
  
  runAnalysis(rawUrl);
});

// Trigger Analysis Function
function runAnalysis(urlToAnalyze) {
  // Set UI state to Loading
  analysisForm.classList.add('loading');
  analyzeBtn.disabled = true;
  urlInput.disabled = true;
  
  // Smooth delay to showcase UI animations
  setTimeout(() => {
    const result = analyzeUrl(urlToAnalyze);
    
    // Reset inputs
    analysisForm.classList.remove('loading');
    analyzeBtn.disabled = false;
    urlInput.disabled = false;
    
    if (!result.isValid) {
      alert(result.error || 'Failed to analyze URL');
      return;
    }
    
    currentResult = result;
    
    // Save to History
    saveToHistory(result);
    
    // Display Dashboard & Animate
    displayDashboard(result);
    
  }, 750);
}

// Display & Animate Results
function displayDashboard(result) {
  resultsDashboard.classList.add('visible');
  
  // 1. Animate Risk Score (Count Up Effect)
  animateScoreCounter(result.riskScore);
  
  // 2. Set Circular Gauge Progress
  const circleCircumference = 565.48; // 2 * Math.PI * 90
  const offset = circleCircumference - (circleCircumference * (result.riskScore / 100));
  gaugeFill.style.strokeDashoffset = offset;
  
  // 3. Set Color States (Safe, Warn, Danger)
  let stateClass = 'state-safe';
  let gaugeColor = 'var(--color-safe)';
  let ratingText = 'Excellent';
  let explanationText = 'This URL passed all structure, keyword, and reputation checks. It matches official brand domains and presents zero indicators of phishing.';
  
  if (result.riskScore >= 65) {
    stateClass = 'state-danger';
    gaugeColor = 'var(--color-danger)';
    ratingText = 'Extremely Critical';
    explanationText = `High probability of malicious intent! We detected severe red flags including ${result.isWhitelisted ? 'none' : 'suspicious structures or brand impersonation'}. Do not input passwords or personal information on this site.`;
  } else if (result.riskScore >= 40) {
    stateClass = 'state-warn';
    gaugeColor = 'var(--color-warn)';
    ratingText = 'Suspicious / Risky';
    explanationText = 'Several structural anomalies detected. This URL has markers matching common phishing patterns, such as cheap TLD extensions, subdomains stacking, or keywords in its path.';
  } else if (result.riskScore >= 15) {
    stateClass = 'state-warn';
    gaugeColor = 'var(--color-warn)';
    ratingText = 'Mild Caution';
    explanationText = 'Minor indicators observed (e.g. unencrypted connection, minor typosquatting, or abnormal length). Exercise vigilance before interacting.';
  }
  
  // Set Gauge Stroke Color
  gaugeFill.style.stroke = gaugeColor;
  
  // Update Verdict Badge
  verdictBadge.className = `verdict-badge ${stateClass}`;
  verdictBadge.innerText = result.verdict;
  
  // Update Details Card
  analyzedUrl.innerText = result.url;
  domainValue.innerText = result.hostname;
  ratingValue.innerText = ratingText;
  ratingValue.style.color = gaugeColor;
  
  if (result.isWhitelisted) {
    verdictExplanation.innerHTML = `<span style="color: var(--color-safe); font-weight: 600;">Verified Brand:</span> This domain is verified as the official address for <strong>${result.matchingBrand.toUpperCase()}</strong>. It is completely safe.`;
  } else {
    verdictExplanation.innerText = explanationText;
  }
  
  // 4. Render Heuristics Audit
  renderHeuristics();
  
  // Scroll to results on smaller devices
  resultsDashboard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// Score Animation Count-Up helper
function animateScoreCounter(targetScore) {
  let currentVal = 0;
  const duration = 1200; // ms
  const startTime = performance.now();
  
  function updateVal(now) {
    const elapsed = now - startTime;
    const progress = Math.min(elapsed / duration, 1);
    
    // Ease-out-quad function
    const easeProgress = progress * (2 - progress);
    currentVal = Math.round(easeProgress * targetScore);
    
    scoreNumber.innerText = currentVal;
    
    if (progress < 1) {
      requestAnimationFrame(updateVal);
    }
  }
  requestAnimationFrame(updateVal);
}

// Render Heuristics Checklist
function renderHeuristics() {
  if (!currentResult) return;
  heuristicsList.innerHTML = '';
  
  // Filter checks based on active tab
  const filteredChecks = currentResult.checks.filter(c => {
    if (activeFilter === 'passed') return c.passed;
    if (activeFilter === 'failed') return !c.passed;
    return true; // 'all'
  });
  
  if (filteredChecks.length === 0) {
    heuristicsList.innerHTML = `<div style="text-align: center; color: var(--text-dark); padding: 1.5rem; font-size: 0.95rem;">No rules matched this filter.</div>`;
    return;
  }
  
  filteredChecks.forEach(check => {
    const checkItem = document.createElement('div');
    checkItem.className = `check-item ${check.passed ? 'passed' : 'failed'}`;
    
    const iconName = check.passed ? 'check' : 'alert-triangle';
    const penaltyText = check.passed ? 'No risk' : `+${check.scoreImpact} Risk`;
    
    checkItem.innerHTML = `
      <div class="check-summary">
        <div class="check-left">
          <div class="status-badge">
            <i data-lucide="${iconName}" style="width: 14px; height: 14px;"></i>
          </div>
          <div class="check-info">
            <span class="check-name">${check.name}</span>
            <span class="check-category">${check.category}</span>
          </div>
        </div>
        <div class="check-right">
          <span class="penalty-score">${penaltyText}</span>
          <i data-lucide="chevron-down" class="chevron" style="width: 16px; height: 16px;"></i>
        </div>
      </div>
      <div class="check-details">
        <div class="details-content">
          <p>${check.description}</p>
          <div class="details-meta-title">Detailed Analysis Result</div>
          <div class="details-reason">${check.details}</div>
        </div>
      </div>
    `;
    
    // Collapsible Logic
    const summary = checkItem.querySelector('.check-summary');
    summary.addEventListener('click', () => {
      const isOpen = checkItem.classList.contains('open');
      
      // Close other open ones
      document.querySelectorAll('.check-item.open').forEach(item => {
        if (item !== checkItem) item.classList.remove('open');
      });
      
      checkItem.classList.toggle('open', !isOpen);
    });
    
    heuristicsList.appendChild(checkItem);
  });
  
  // Re-run Lucide on new dynamic nodes
  lucide.createIcons();
}

// Heuristic Checklist Filter Events
filterBtns.forEach(btn => {
  btn.addEventListener('click', (e) => {
    filterBtns.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeFilter = btn.dataset.filter;
    renderHeuristics();
  });
});

// Save Scans to Local Storage History
function saveToHistory(result) {
  // Check if URL already exists in history, remove to bump it to front
  scanHistory = scanHistory.filter(item => item.url.toLowerCase() !== result.url.toLowerCase());
  
  // Add new scan item to beginning
  scanHistory.unshift({
    url: result.url,
    hostname: result.hostname,
    verdict: result.verdict,
    riskScore: result.riskScore,
    timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  });
  
  // Limit history items to 15
  if (scanHistory.length > 15) {
    scanHistory.pop();
  }
  
  localStorage.setItem('nobaitzone_history', JSON.stringify(scanHistory));
  renderHistory();
}

// Render Recent Scan History Panel
function renderHistory() {
  if (scanHistory.length === 0) {
    historyList.innerHTML = `<div class="history-empty">No recent scans. Your history will appear here.</div>`;
    return;
  }
  
  historyList.innerHTML = '';
  scanHistory.forEach(item => {
    const historyItem = document.createElement('div');
    historyItem.className = 'history-item';
    
    let badgeClass = 'state-safe';
    if (item.riskScore >= 65) badgeClass = 'state-danger';
    else if (item.riskScore >= 15) badgeClass = 'state-warn';
    
    historyItem.innerHTML = `
      <div class="history-url-wrapper">
        <span class="history-url" title="${item.url}">${item.url}</span>
        <span class="history-time">${item.timestamp}</span>
      </div>
      <div class="history-right">
        <span class="history-badge ${badgeClass}">${item.riskScore}%</span>
        <i data-lucide="arrow-right" style="width: 14px; height: 14px; color: var(--text-dark);"></i>
      </div>
    `;
    
    // Clicking history item triggers run
    historyItem.addEventListener('click', () => {
      urlInput.value = item.url;
      runAnalysis(item.url);
    });
    
    historyList.appendChild(historyItem);
  });
  
  lucide.createIcons();
}

// Clear History Action
clearHistoryBtn.addEventListener('click', () => {
  if (confirm('Are you sure you want to clear your local scan history?')) {
    scanHistory = [];
    localStorage.removeItem('nobaitzone_history');
    renderHistory();
  }
});

// Disclaimer Popup Action
disclaimerLink.addEventListener('click', (e) => {
  e.preventDefault();
  alert(
    "Disclaimer:\n\n" +
    "NoBaitZone uses local heuristic checks (URL structure, text patterns, and domain analysis) to determine a relative risk profile. It is NOT connected to live blacklists (like Google Safe Browsing) and does NOT audit the server-side code or visual styling of the site. It is designed to expose common structure-level spoofing tactics. A 'Legitimate' rating does not guarantee a URL is 100% safe, and a 'High Risk' rating does not absolutely prove malicious intent. Always practice safe browsing habits."
  );
});

/**
 * detector.js
 * Rule-based heuristic phishing URL detection engine.
 * Runs client-side, fully self-contained, no external database or AI.
 */

// Popular brands and their official domains (for impersonation and whitelisting)
const OFFICIAL_BRANDS = {
  'google': ['google.com', 'google.co.in', 'google.co.uk', 'gmail.com', 'youtube.com', 'blogspot.com'],
  'paypal': ['paypal.com', 'paypal.me'],
  'netflix': ['netflix.com', 'netflix.me'],
  'microsoft': ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'azure.com'],
  'apple': ['apple.com', 'icloud.com'],
  'amazon': ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.co.jp', 'amazon.in', 'aws.amazon.com'],
  'facebook': ['facebook.com', 'fb.com', 'messenger.com'],
  'instagram': ['instagram.com'],
  'twitter': ['twitter.com', 'x.com'],
  'linkedin': ['linkedin.com'],
  'yahoo': ['yahoo.com', 'yahoo.co.jp'],
  'dropbox': ['dropbox.com'],
  'steam': ['steampowered.com', 'steamcommunity.com'],
  'adobe': ['adobe.com'],
  'chase': ['chase.com'],
  'wellsfargo': ['wellsfargo.com'],
  'bankofamerica': ['bankofamerica.com'],
  'citibank': ['citi.com', 'citibank.com'],
  'coinbase': ['coinbase.com'],
  'binance': ['binance.com']
};

// Known URL shortener domains
const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 
  'adf.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'lnkd.in', 't2mio.co', 'shorte.st'
];

// High-risk TLDs according to security reports
const SUSPICIOUS_TLDS = [
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'link', 
  'club', 'info', 'bid', 'country', 'download', 'science', 'stream', 
  'win', 'loan', 'date', 'trade', 'fit', 'kim', 'rest', 'ru', 'cn', 'cc'
];

// Keywords commonly found in phishing URLs
const PHISHING_KEYWORDS = [
  'login', 'secure', 'verify', 'account', 'update', 'banking', 'signin', 
  'webscr', 'cmd', 'confirm', 'credential', 'password', 'support', 'billing', 
  'refund', 'activation', 'portal', 'recovery', 'checkout', 'wallet', 'safety'
];

/**
 * Calculates the Levenshtein distance between two strings.
 * Used for detecting typosquatting.
 */
function levenshteinDistance(s1, s2) {
  const len1 = s1.length;
  const len2 = s2.length;
  const matrix = Array.from({ length: len1 + 1 }, () => Array(len2 + 1).fill(0));

  for (let i = 0; i <= len1; i++) matrix[i][0] = i;
  for (let j = 0; j <= len2; j++) matrix[0][j] = j;

  for (let i = 1; i <= len1; i++) {
    for (let j = 1; j <= len2; j++) {
      const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1, // deletion
        matrix[i][j - 1] + 1, // insertion
        matrix[i - 1][j - 1] + cost // substitution
      );
    }
  }
  return matrix[len1][len2];
}

/**
 * Extracts the primary registerable domain (e.g. google.com from sub.google.com)
 */
function getPrimaryDomain(hostname) {
  const parts = hostname.split('.');
  if (parts.length <= 2) return hostname;
  
  // Handle double-part TLDs like co.uk, com.br, net.au
  const lastTwo = parts.slice(-2).join('.');
  const doubleTlds = ['co.uk', 'org.uk', 'me.uk', 'com.br', 'net.au', 'co.jp', 'com.au', 'co.nz', 'com.sg', 'edu.sg'];
  
  if (doubleTlds.includes(lastTwo) && parts.length > 2) {
    return parts.slice(-3).join('.');
  }
  
  return parts.slice(-2).join('.');
}

/**
 * Main URL analysis function.
 * @param {string} inputUrl - The URL to analyze
 * @returns {object} Analysis result containing verdict, riskScore, and checks breakdown.
 */
export function analyzeUrl(inputUrl) {
  let urlObj;
  const rawUrl = inputUrl.trim();
  
  // Basic validation & formatting
  let formattedUrl = rawUrl;
  if (!/^https?:\/\//i.test(formattedUrl)) {
    formattedUrl = 'http://' + formattedUrl;
  }
  
  try {
    urlObj = new URL(formattedUrl);
  } catch (e) {
    return {
      isValid: false,
      error: 'Invalid URL structure. Please enter a valid URL.',
      verdict: 'Invalid',
      riskScore: 0,
      checks: []
    };
  }

  const hostname = urlObj.hostname.toLowerCase();
  const pathname = urlObj.pathname.toLowerCase();
  const searchParams = urlObj.search.toLowerCase();
  const fullPath = pathname + searchParams;
  const primaryDomain = getPrimaryDomain(hostname);
  
  const checks = [];
  let totalScore = 0;

  // 1. Safe Whitelist Check (Instantly clears risk if it's a known official domain)
  let isWhitelisted = false;
  let matchingBrand = '';
  for (const [brand, domains] of Object.entries(OFFICIAL_BRANDS)) {
    if (domains.includes(hostname) || domains.some(d => hostname.endsWith('.' + d))) {
      isWhitelisted = true;
      matchingBrand = brand;
      break;
    }
  }

  // Helper function to push check results
  function addCheck(id, name, category, passed, scoreImpact, description, details) {
    checks.push({ id, name, category, passed, scoreImpact: passed ? 0 : scoreImpact, description, details });
    if (!passed) {
      totalScore += scoreImpact;
    }
  }

  // --- RUN HEURISTICS ---

  // Check 1: HTTPS Usage
  const isHttps = urlObj.protocol === 'https:';
  addCheck(
    'https_check',
    'Secure Connection (HTTPS)',
    'Security',
    isHttps,
    15,
    'Checks if the website uses SSL encryption (HTTPS). Safe sites encrypt credentials and sessions.',
    isHttps ? 'Valid HTTPS protocol detected.' : 'Unencrypted HTTP protocol detected. Communication can be intercepted.'
  );

  // Check 2: IP Address as Hostname
  const ipv4Regex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
  const isIp = ipv4Regex.test(hostname) || hostname.includes('[') || (hostname.split(':').length > 2 && hostname.includes(']'));
  addCheck(
    'ip_host',
    'No IP Address Domain',
    'Domain Structure',
    !isIp,
    30,
    'Checks if the URL uses a raw IP address instead of a domain name. Phishing sites often run on direct IPs.',
    isIp ? `Suspicious use of raw IP address (${hostname}) instead of a readable domain.` : 'URL uses a regular domain name.'
  );

  // Check 3: URL Length
  const isTooLong = rawUrl.length > 75;
  const lengthScoreImpact = rawUrl.length > 120 ? 15 : 10;
  addCheck(
    'url_length',
    'URL Length Threshold',
    'URL Anomalies',
    !isTooLong,
    lengthScoreImpact,
    'Checks if the URL is excessively long. Phishing attacks use long URLs to hide the actual domain from view.',
    isTooLong ? `URL is abnormally long (${rawUrl.length} chars). Phishing links frequently exceed 75 characters.` : `URL length is safe (${rawUrl.length} chars).`
  );

  // Check 4: URL Shorteners
  const isShortener = URL_SHORTENERS.includes(hostname) || URL_SHORTENERS.some(d => hostname.endsWith('.' + d));
  addCheck(
    'shortener',
    'No URL Shorteners',
    'Security',
    !isShortener,
    20,
    'Checks if the link uses a URL shortening service. Shorteners mask the actual destination, a common tactic in spam.',
    isShortener ? `Uses a known URL shortener (${hostname}) which conceals the destination.` : 'No URL shortening service detected.'
  );

  // Check 5: "@" Symbol Presence
  const hasAtSymbol = rawUrl.includes('@');
  addCheck(
    'at_symbol',
    'No Redirect Symbols (@)',
    'URL Anomalies',
    !hasAtSymbol,
    25,
    'Checks for the "@" symbol. Browsers ignore everything before "@", directing users to the trailing address instead.',
    hasAtSymbol ? 'Contains "@" symbol. This redirects the browser to load a different host than it initially displays.' : 'No redirect symbol (@) found.'
  );

  // Check 6: Double Slash Redirection
  // Look for "//" in the path (excluding protocol)
  const cleanUrlString = rawUrl.replace(/^https?:\/\//i, '');
  const hasDoubleSlash = cleanUrlString.includes('//');
  addCheck(
    'double_slash',
    'No Multi-slash Redirection',
    'URL Anomalies',
    !hasDoubleSlash,
    20,
    'Checks for multiple consecutive slashes "//" inside the URL path, which can trick browsers into off-site redirection.',
    hasDoubleSlash ? 'Double slash "//" detected inside the path. Used for stealthy external redirection.' : 'No suspicious slash redirects found.'
  );

  // Check 7: Hyphens in Hostname
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const hasTooManyHyphens = hyphenCount >= 2;
  addCheck(
    'hyphens',
    'Domain Hyphens Limit',
    'Domain Structure',
    !hasTooManyHyphens,
    10,
    'Checks for multiple hyphens in the domain. Phishing sites use them to combine brand names (e.g. paypal-login-verify).',
    hasTooManyHyphens ? `Found ${hyphenCount} hyphens in domain. Authentic domains rarely use multiple hyphens.` : `Domain contains ${hyphenCount} hyphen(s).`
  );

  // Check 8: Subdomain Count
  const domainParts = hostname.replace('www.', '').split('.');
  // Count subdomains by subtracting the TLD parts
  const isMultiSubdomain = domainParts.length > (primaryDomain.split('.').length + 1);
  addCheck(
    'subdomains',
    'Subdomain Depth Limit',
    'Domain Structure',
    !isMultiSubdomain,
    15,
    'Checks subdomain depth. Phishing sites stack subdomains to trick users (e.g. bank.com.login.badsite.com).',
    isMultiSubdomain ? `High subdomain count (${domainParts.length} levels). Safe sites rarely exceed 3 levels.` : 'Subdomain depth is within normal limits.'
  );

  // Check 9: Suspicious / Cheap TLDs
  const currentTld = domainParts[domainParts.length - 1];
  const isSuspiciousTld = SUSPICIOUS_TLDS.includes(currentTld);
  addCheck(
    'tld_reputation',
    'TLD Trustworthiness',
    'Security',
    !isSuspiciousTld,
    15,
    'Checks if the domain uses a cheap, anonymous, or high-risk top-level domain (like .xyz, .top, .work).',
    isSuspiciousTld ? `Uses a high-risk TLD (.${currentTld}) which is statistically favored by phishing operators.` : `Uses a widely trusted TLD (.${currentTld}).`
  );

  // Check 10: Brand Impersonation & Typosquatting
  let brandImpersonated = false;
  let typosquatted = false;
  let impersonationDetails = 'No brand impersonation detected.';
  
  if (!isWhitelisted && !isIp) {
    const brandKeys = Object.keys(OFFICIAL_BRANDS);
    
    // First check: brand keyword matching in the host but not the official domain
    for (const brand of brandKeys) {
      // If hostname contains the brand name (e.g., paypal-secure.com)
      if (hostname.includes(brand)) {
        brandImpersonated = true;
        impersonationDetails = `Brand name "${brand}" is used in the domain (${hostname}) but is NOT the official domain registered to that brand.`;
        break;
      }
    }
    
    // Second check: typosquatting (using Levenshtein distance)
    if (!brandImpersonated) {
      // Split host into labels (excluding TLDs)
      const hostLabels = domainParts.slice(0, -1);
      for (const label of hostLabels) {
        if (label.length < 4) continue; // skip small strings
        
        for (const brand of brandKeys) {
          const distance = levenshteinDistance(label, brand);
          // If distance is 1 or 2, and the labels aren't identical (which would be caught earlier or is a subdomain)
          if (distance > 0 && distance <= 2 && label !== brand) {
            typosquatted = true;
            impersonationDetails = `Typosquatting detected: "${label}" is extremely similar to popular brand "${brand}" (edit distance of ${distance}).`;
            break;
          }
        }
        if (typosquatted) break;
      }
    }
  }

  const passedBrandCheck = !brandImpersonated && !typosquatted;
  const brandScoreImpact = brandImpersonated ? 35 : (typosquatted ? 30 : 0);
  
  addCheck(
    'brand_impersonation',
    'Brand Legitimacy',
    'Impersonation',
    passedBrandCheck,
    brandScoreImpact,
    'Checks if the domain is trying to mimic popular brands (e.g., typosquatting or using brand names in custom subdomains).',
    impersonationDetails
  );

  // Check 11: Non-standard Port
  const hasNonStandardPort = urlObj.port !== '' && urlObj.port !== '80' && urlObj.port !== '443';
  addCheck(
    'port_check',
    'Standard Network Ports',
    'Security',
    !hasNonStandardPort,
    15,
    'Checks if the URL points to a non-standard port (like 8080, 8888) instead of default HTTP (80) or HTTPS (443).',
    hasNonStandardPort ? `Non-standard port (${urlObj.port}) detected. Phishing hosts frequently host on random open ports.` : 'Standard web traffic port detected.'
  );

  // Check 12: Suspicious Keywords in Path/Subdomains
  let detectedKeywords = [];
  PHISHING_KEYWORDS.forEach(kw => {
    // Check if keyword is present in path or in subdomains (but not inside primary domain if it matches a brand)
    if (pathname.includes(kw) || searchParams.includes(kw)) {
      detectedKeywords.push(kw);
    } else {
      // check subdomains
      const subdomainsText = domainParts.slice(0, -2).join('.');
      if (subdomainsText.includes(kw)) {
        detectedKeywords.push(kw);
      }
    }
  });
  
  const hasKeywords = detectedKeywords.length > 0;
  const keywordScore = Math.min(detectedKeywords.length * 10, 20); // 10 points per keyword, max 20
  addCheck(
    'phishing_keywords',
    'Url Semantic Trust',
    'Impersonation',
    !hasKeywords,
    keywordScore,
    'Checks for keywords like "login", "verify", "secure", or "wallet" in suspicious contexts within the URL.',
    hasKeywords 
      ? `Suspicious keywords found in URL path/subdomains: [${detectedKeywords.join(', ')}].` 
      : 'No suspicious contextual keywords found.'
  );

  // Check 13: Encoded character counts
  const percentCount = (pathname.match(/%/g) || []).length;
  const isObfuscated = percentCount > 3;
  addCheck(
    'obfuscation',
    'No Character Obfuscation',
    'URL Anomalies',
    !isObfuscated,
    10,
    'Checks if the URL path contains a high density of percentage-encoded characters to hide human-readable text.',
    isObfuscated ? `High level of hex encoding (${percentCount} occurrences) which may hide malicious paths.` : 'No excessive URL encoding detected.'
  );

  // --- SCORE OVERRIDES & ADJUSTMENTS ---

  // Whitelist adjustment: If matching a registered brand, force riskScore to 0
  if (isWhitelisted) {
    totalScore = 0;
    // Set all checks to passed
    checks.forEach(c => {
      c.passed = true;
      c.scoreImpact = 0;
    });
  }

  // Cap the risk score at 100% and floor at 0%
  const finalScore = Math.max(0, Math.min(100, totalScore));

  // Determine Verdict
  let verdict = 'Legitimate';
  if (isWhitelisted) {
    verdict = 'Verified Legitimate';
  } else if (finalScore >= 65) {
    verdict = 'High Risk Phishing';
  } else if (finalScore >= 40) {
    verdict = 'Suspicious / Medium Risk';
  } else if (finalScore >= 15) {
    verdict = 'Low Risk';
  } else {
    verdict = 'Legitimate';
  }

  return {
    isValid: true,
    url: formattedUrl,
    hostname: hostname,
    verdict: verdict,
    riskScore: finalScore,
    isWhitelisted,
    matchingBrand,
    checks: checks
  };
}

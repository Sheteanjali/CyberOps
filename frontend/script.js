/*
============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with
         OSINT-Based Phishing Detection
Description:
Controls the complete frontend including cybersecurity
simulations, real passive AI/OSINT phishing investigation,
ML prediction, evidence correlation, backend AI Lab Coach,
Start Lab → Learn / Practice / Investigate / Challenge progression, quiz,
progress tracking and certificate generation.
============================================================
*/
// ============================================================
// GLOBAL STATE
// ============================================================
//Ai_cy
const S = {
    view: 'dashboard',
    progress: new Set(
        JSON.parse(
            localStorage.getItem('progress') || '[]'
        )
    ),
    quizScore:
        localStorage.getItem('quizScore') || '--',
    phishIndex: 0,
    walk: 0,
    social: 0,
    socialScore: 0
};
// ============================================================
// APPLICATION VIEWS
// ============================================================
const views = [
    ['dashboard', 'Training Path', ''],
    ['phishing', 'Phishing', '01'],
    ['investigator', 'AI / OSINT', '02'],
    ['xss', 'XSS', '03'],
    ['sqli', 'SQL Injection', '04'],
    ['password', 'Credentials', '05'],
    ['malware', 'Malware', '06'],
    ['virus', 'Propagation', '07'],
    ['ransomware', 'Ransomware', '08'],
    ['social', 'Social Engineering', '09'],
    ['weak', 'Weak Passwords', '10'],
    ['leakage', 'Data Exposure', '11'],
    ['quiz', 'Final Challenge', '']
];
// ============================================================
// PHISHING EMAIL DATA
// ============================================================
const emails = [
{id:'PH-001',cat:'Microsoft 365',received:'Today, 09:14 AM',displayFrom:'Microsoft 365 Security',from:'Microsoft 365 Security <security-noreply@micros0ft-auth.example>',to:'Employee <employee@company.example>',replyTo:'m365-helpdesk@account-recovery.example',sub:'Action required: Unusual sign-in activity detected',body:`Hello,<br><br>We detected an unusual sign-in to your Microsoft 365 account from a new Windows device.<br><br><b>Location:</b> Frankfurt, Germany<br><b>Time:</b> 09:08 AM<br><b>IP:</b> 198.51.100.42<br><br>If this was not you, review the activity immediately to prevent mailbox suspension.<br><br><span class="mail-cta">Review sign-in activity</span><br><br>Microsoft 365 Security Team`,link:'https://login-microsoft365-security.example/session/verify',attachment:'None',auth:'SPF: fail • DKIM: none • DMARC: fail',phish:true,signals:['Trusted-service impersonation','“micros0ft” uses zero instead of letter o','Reply-To domain differs','Urgent suspension language','Destination is not the claimed organization domain'],why:'Credential-phishing simulation: familiar branding hides sender, Reply-To and destination mismatches.'},
{id:'PH-002',cat:'Banking / KYC',received:'Today, 08:37 AM',displayFrom:'Account Protection',from:'Account Protection <alerts@secure-banking-notice.example>',to:'Customer <customer@example.test>',replyTo:'verify@kyc-resolution.example',sub:'KYC verification pending — account restrictions scheduled',body:`Dear Customer,<br><br>Your KYC profile requires re-verification. UPI, card and online banking services may be restricted today.<br><br>Please confirm your PAN, Aadhaar and card information using the verification page.<br><br><span class="mail-cta">Complete KYC Verification</span><br><br>Customer Verification Desk`,link:'https://secure-kyc-update.example/online/verify',attachment:'KYC_Notice.pdf.html',auth:'SPF: softfail • DKIM: none • DMARC: fail',phish:true,signals:['Generic greeting','Threat of account restriction','Sensitive identity/payment request','Deceptive .pdf.html attachment','Unrelated destination domain'],why:'The lure resembles a real KYC notice but requests sensitive information through an unrelated domain.'},
{id:'PH-003',cat:'Delivery',received:'Yesterday, 06:42 PM',displayFrom:'Parcel Delivery',from:'Parcel Delivery <tracking@parcel-redelivery.example>',to:'Recipient <recipient@example.test>',replyTo:'support@parcel-redelivery.example',sub:'Delivery attempt failed — address confirmation required',body:`Hello,<br><br>We attempted delivery at 5:56 PM but could not confirm the address.<br><br><b>Tracking:</b> IN-5841-2907<br><b>Redelivery fee:</b> ₹24.90<br><br>Confirm your address and payment to schedule another delivery.<br><br><span class="mail-cta">Schedule Redelivery</span>`,link:'https://parcel-redelivery.example/track/IN-5841-2907',attachment:'None',auth:'SPF: pass • DKIM: none • DMARC: none',phish:true,signals:['Unexpected small payment','Unknown courier identity','Unsolicited payment request','SPF can pass for an attacker-owned domain'],why:'A passing SPF result does not prove the sender is the real courier; identity and destination still need verification.'},
{id:'PH-004',cat:'Business Email Compromise',received:'Today, 10:02 AM',displayFrom:'Managing Director',from:'Managing Director <director.office@executive-mail.example>',to:'Finance Team <finance@company.example>',replyTo:'director.private@consultant-mail.example',sub:'Confidential: supplier payment before 11:00',body:`Hi,<br><br>I need you to process the attached supplier invoice before 11:00. I am entering a board meeting, so please do not call. Keep this confidential until the transaction is completed.<br><br>Send me confirmation once done.<br><br>Regards,<br>Managing Director`,link:'No external link',attachment:'Supplier_Invoice_Sept.pdf',auth:'SPF: pass • DKIM: pass • DMARC: pass for sender domain',phish:true,signals:['Executive impersonation','Secrecy and time pressure','Unusual payment request','Reply-To differs','Authentication may pass for an attacker-owned domain'],why:'Business Email Compromise can use a technically authenticated attacker-owned domain, so payment changes require out-of-band verification.'},
{id:'PH-005',cat:'Cloud / Spear Phishing',received:'Today, 07:51 AM',displayFrom:'Document Sharing',from:'Document Sharing <share@document-center.example>',to:'Employee <employee@company.example>',replyTo:'share@document-center.example',sub:'Anjali shared “Placement_Results_2026.pdf” with you',body:`A document has been shared with you.<br><br><b>File:</b> Placement_Results_2026.pdf<br><b>Permission:</b> View only<br><b>Expires:</b> Tonight, 11:59 PM<br><br><span class="mail-cta">Open shared document</span><br><br>You may be asked to sign in to continue.`,link:'https://document-center.example/shared/placement-results',attachment:'None',auth:'SPF: pass • DKIM: pass • DMARC: pass',phish:true,signals:['Targeted interesting filename','Artificial expiry pressure','Valid authentication can belong to attacker domain','Sign-in occurs on non-corporate domain'],why:'A polished spear-phishing message can pass email authentication; those controls do not make an unrelated domain trustworthy.'},
{id:'PH-006',cat:'QR Phishing',received:'Today, 11:20 AM',displayFrom:'IT Service Desk',from:'IT Service Desk <helpdesk@it-service-notice.example>',to:'All Staff <allstaff@company.example>',replyTo:'helpdesk@it-service-notice.example',sub:'MFA enrollment expires today — scan to retain access',body:`Hello Team,<br><br>The authentication platform migration is almost complete. Accounts not enrolled before 5:00 PM may lose remote access.<br><br><div class="qr-demo">▦<small>TRAINING QR</small></div><br>Scan the QR code using your phone to continue enrollment.<br><br>IT Service Desk`,link:'QR destination: https://mfa-enrollment-security.example/device',attachment:'None',auth:'SPF: pass • DKIM: none • DMARC: none',phish:true,signals:['Urgent MFA migration claim','QR hides destination from normal hovering','Sender is not company IT domain','QR destination is unrelated'],why:'QR phishing shifts interaction to a phone where destination inspection may be harder; start enrollment from the official portal.'},
{id:'PH-007',cat:'Safe / HR',received:'Yesterday, 04:15 PM',displayFrom:'Human Resources',from:'Human Resources <hr@company.example>',to:'Employee <employee@company.example>',replyTo:'hr@company.example',sub:'2026 holiday calendar published',body:`Hello Team,<br><br>The 2026 holiday calendar has been published. Open the HR portal from the company intranet and select <b>Policies → Holiday Calendar</b>.<br><br>This email does not require credentials or an external link.<br><br>Human Resources`,link:'No external link — use company intranet',attachment:'None',auth:'SPF: pass • DKIM: pass • DMARC: pass',phish:false,signals:['Expected internal sender','No external login/payment request','Independent intranet navigation','Sender and Reply-To match'],why:'This is a safer communication pattern: informational content with independent navigation to a known internal portal.'},
{id:'PH-008',cat:'Safe / Security',received:'Today, 09:30 AM',displayFrom:'Security Operations',from:'Security Operations <soc@company.example>',to:'Employee <employee@company.example>',replyTo:'soc@company.example',sub:'Security awareness exercise completed',body:`Hello,<br><br>Your assigned security-awareness exercise is complete. No action is required from this email.<br><br>To review the result, open the company intranet and navigate to <b>Learning → Security Awareness</b>.<br><br>Security Operations`,link:'No external link',attachment:'None',auth:'SPF: pass • DKIM: pass • DMARC: pass',phish:false,signals:['No urgency','No sensitive-data request','No embedded external destination','Sender identity is consistent'],why:'This message avoids pressure and does not ask the recipient to authenticate through an email-provided destination.'},
{id:'PH-009',cat:'Safe / Banking',received:'Yesterday, 08:06 PM',displayFrom:'Transaction Alerts',from:'Transaction Alerts <alerts@bank.example>',to:'Customer <customer@example.test>',replyTo:'alerts@bank.example',sub:'Debit card transaction notification',body:`Dear Customer,<br><br>A card transaction notification has been generated.<br><br>If you do not recognize it, open your bank's official mobile application or call the number printed on the back of your card.<br><br>This email does not contain a sign-in link and will never ask for your PIN, CVV or OTP.`,link:'No sign-in link',attachment:'None',auth:'SPF: pass • DKIM: pass • DMARC: pass',phish:false,signals:['No sign-in link','No PIN/CVV/OTP request','Independent contact channel','No attachment/payment request'],why:'The message recommends independent verification instead of routing the user through an email-provided login page.'},
{id:'PH-010',cat:'Safe / Delivery',received:'Today, 01:05 PM',displayFrom:'Courier Updates',from:'Courier Updates <updates@courier.example>',to:'Recipient <recipient@example.test>',replyTo:'updates@courier.example',sub:'Package delivered',body:`Hello,<br><br>Your parcel was marked delivered at 12:58 PM.<br><br><b>Tracking:</b> DEMO-438291<br><br>No payment or account verification is required. For more details, open the courier application you normally use and enter the tracking number manually.`,link:'No external link',attachment:'None',auth:'SPF: pass • DKIM: pass • DMARC: pass',phish:false,signals:['Informational only','No unexpected fee','No credential request','Uses independently known app'],why:'This legitimate comparison case provides information without forcing an external login or payment flow.'}
];
// ============================================================
// SOCIAL ENGINEERING SCENARIOS
// ============================================================
const socialScenarios = [
    [
        'A caller says they are IT and need your OTP to fix email.',
        'Refuse and contact IT through the official helpdesk',
        'Share OTP quickly'
    ],
    [
        'A manager-looking email asks for gift cards secretly.',
        'Verify by phone or another trusted channel',
        'Buy them immediately'
    ],
    [
        'A USB drive labeled Salary Data is found in parking.',
        'Give it to security/IT without plugging it in',
        'Open it to identify the owner'
    ],
    [
        'A text says your bank account is frozen and includes a link.',
        'Open the official banking app independently',
        'Tap the link and sign in'
    ],
    [
        'Someone tailgates behind you saying they forgot their badge.',
        'Ask them to use the approved visitor/access process',
        'Hold the secure door open'
    ],
    [
        'A recruiter asks you to install an unknown interview tool.',
        'Verify the company and software source first',
        'Disable antivirus and install it'
    ],
    [
        'A supplier suddenly changes bank account details by email.',
        'Confirm using a known phone number',
        'Pay the new account immediately'
    ],
    [
        'A caller creates panic about a family emergency and money.',
        'Verify the person and situation independently',
        'Transfer money immediately'
    ],
    [
        'A QR code poster promises free Wi-Fi login.',
        'Use the known official network instructions',
        'Scan and enter corporate credentials'
    ],
    [
        'A colleague asks for a confidential file from a personal email.',
        'Verify identity and use approved sharing channels',
        'Send it because the name looks familiar'
    ],
    [
        'A pop-up says antivirus expired and asks to call a number.',
        'Close it and check the installed security tool',
        'Call the number and grant remote access'
    ],
    [
        'A survey promises a reward for your company password.',
        'Never provide passwords; report the request',
        'Submit it for the reward'
    ]
];
// ============================================================
// STATE STORAGE
// ============================================================
function save() {
    localStorage.setItem(
        'progress',
        JSON.stringify([...S.progress])
    );
    localStorage.setItem(
        'quizScore',
        S.quizScore
    );
}
function mark(view) {
    S.progress.add(view);
    save();
}
// ============================================================
// TOAST MESSAGE
// ============================================================
function toast(text) {
    const element =
        document.getElementById('toast');
    element.textContent = text;
    element.classList.add('show');
    setTimeout(
        () => element.classList.remove('show'),
        1800
    );
}
// ============================================================
// NAVIGATION
// ============================================================
function nav() {
    const navigation = document.getElementById('nav');
    if (!navigation) {
        return;
    }
    navigation.innerHTML = views.map(([id, label, code]) => {
        const roomNumber = code
            ? `<span class="nav-room-number">${code}</span>`
            : `<span class="nav-room-number nav-room-number-empty"></span>`;
        return `
            <button
                class="nav-btn ${S.view === id ? 'active' : ''}"
                data-view="${id}"
                type="button"
            >
                ${roomNumber}
                <span class="nav-room-label">${label}</span>
            </button>
        `;
    }).join('');
    navigation
        .querySelectorAll('button')
        .forEach(button => {
            button.onclick = () => show(button.dataset.view);
        });
}
function setTitle(
    title,
    subtitle
) {
    document.getElementById(
        'pageTitle'
    ).textContent = title;
    document.getElementById(
        'pageSub'
    ).textContent = subtitle;
}
function show(view) {
    S.view = view;
    mark(view);
    nav();
    document
        .querySelector('.sidebar')
        .classList.remove('open');
    const renderer =
        renderers[view]
        || renderDashboard;
    renderer();
}
// ============================================================
// DASHBOARD
// ============================================================
function renderDashboard() {
    setTitle(
        'Threat Dashboard',
        'AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection'
    );
    const cards =
        views
        .slice(1)
        .map(
            ([id, label]) => `
                <div class="card">
                    <span class="badge">
                        ${
                            S.progress.has(id)
                            ? 'Explored'
                            : 'Not explored'
                        }
                    </span>
                    <h3>
                        ${label}
                    </h3>
                    <button
                        class="btn secondary"
                        onclick="show('${id}')"
                    >
                        Open module
                    </button>
                </div>
            `
        )
        .join('');
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="grid">
            <div class="card">
                <div class="muted">
                    Threats Covered
                </div>
                <div class="metric">
                    10
                </div>
            </div>
            <div class="card">
                <div class="muted">
                    Topics Explored
                </div>
                <div class="metric">
                    ${
                        Math.max(
                            0,
                            S.progress.size - 1
                        )
                    }
                </div>
            </div>
            <div class="card">
                <div class="muted">
                    Quiz Score
                </div>
                <div class="metric">
                    ${S.quizScore}
                </div>
            </div>
            <div class="card">
                <div class="muted">
                    AI / OSINT Module
                </div>
                <div class="metric">
                    Ready
                </div>
            </div>
        </div>
        <h2>
            All Modules
        </h2>
        <div class="grid">
            ${cards}
        </div>
    `;
}
// ============================================================
// PHISHING SIMULATOR
// ============================================================
function renderPhishing() {
    setTitle(
        'Phishing Simulator',
        'Identify phishing red flags and investigate suspicious URLs.'
    );
    const email =
        emails[S.phishIndex];
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card">
            <h2>
                What is Phishing?
            </h2>
            <p>
                Phishing is a social-engineering attack where
                attackers impersonate trusted senders to trick
                users into revealing credentials, opening
                malicious links, or sharing sensitive information.
            </p>
        </div>
        <div class="two">
            <div class="card">
                <div class="row">
                    <span class="badge">
                        ${email.cat}
                    </span>
                    <span class="muted">
                        Email ${
                            S.phishIndex + 1
                        }/${emails.length}
                    </span>
                </div>
                <h3>
                    Is this email Safe or Phishing?
                </h3>
                <div class="email">
                    <div class="meta">
                        <b>From</b>
                        <span>
                            ${email.from}
                        </span>
                        <b>Subject</b>
                        <span>
                            ${email.sub}
                        </span>
                    </div>
                    <div class="email-body">
                        ${email.body}
                        <p>
                            <b>Link:</b>
                            ${email.link}
                        </p>
                    </div>
                </div>
                <div
                    id="phishFeedback"
                    class="clue hidden"
                ></div>
                <div class="row">
                    <button
                        class="btn"
                        onclick="judgeEmail(false)"
                    >
                        Mark Safe
                    </button>
                    <button
                        class="btn danger"
                        onclick="judgeEmail(true)"
                    >
                        Mark Phishing
                    </button>
                    <button
                        class="btn secondary"
                        onclick="nextEmail()"
                    >
                        Next Email →
                    </button>
                </div>
            </div>
            <div class="card">
                <h3>
                    Annotated Walkthrough
                </h3>
                <p>
                    Step through common phishing clues.
                </p>
                <div
                    id="walkBox"
                    class="clue"
                ></div>
                <div class="row">
                    <button
                        class="btn secondary"
                        onclick="walk(-1)"
                    >
                        ← Previous
                    </button>
                    <button
                        class="btn"
                        onclick="walk(1)"
                    >
                        Next clue →
                    </button>
                </div>
                <hr>
                <h3>
                    Analyze a Suspicious URL
                </h3>
                <p class="muted">
                    Move from simulation to the AI/OSINT
                    investigator without opening the URL.
                </p>
                <button
                    class="btn"
                    onclick="show('investigator')"
                >
                    Open Phishing Investigator
                </button>
            </div>
        </div>
    `;
    renderWalk();
}
window.judgeEmail = (
    phishingChoice
) => {
    const email =
        emails[S.phishIndex];
    const feedback =
        document.getElementById(
            'phishFeedback'
        );
    feedback.classList.remove(
        'hidden'
    );
    feedback.innerHTML = `
        <b>
            ${
                phishingChoice ===
                email.phish
                ? 'Correct'
                : 'Not quite'
            }.
        </b>
        ${email.why}
    `;
};
window.nextEmail = () => {
    S.phishIndex =
        (
            S.phishIndex + 1
        ) % emails.length;
    renderPhishing();
};
// ============================================================
// PHISHING WALKTHROUGH
// ============================================================
const clues = [
    'Sender domain: compare it carefully with the real organization domain.',
    'Urgency: attackers often pressure users to act before thinking.',
    'Link destination: look for misspellings, unrelated domains, shorteners, or raw IP addresses.',
    'Sensitive request: passwords, OTPs, card details, and payments deserve independent verification.',
    'Safe response: use the official app/site or a trusted contact method instead of the message link.'
];
function renderWalk() {
    const box =
        document.getElementById(
            'walkBox'
        );
    if (!box) {
        return;
    }
    box.innerHTML = `
        <b>
            Clue ${
                S.walk + 1
            }/${clues.length}
        </b>
        <br>
        ${clues[S.walk]}
    `;
}
window.walk = (
    direction
) => {
    S.walk =
        (
            S.walk
            + direction
            + clues.length
        ) % clues.length;
    renderWalk();
};
// ============================================================
// AI PHISHING INVESTIGATOR
// ============================================================
function renderInvestigator() {
    setTitle(
        'AI Phishing Investigator',
        'URL analysis + OSINT + ML + SSL + domain intelligence + threat intelligence + AI explanation.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card stack">
            <div>
                <h2>
                    🔎 Analyze Suspicious URL
                </h2>
                <p class="muted">
                    The system performs passive defensive
                    analysis without opening or executing
                    the submitted webpage.
                </p>
            </div>
            <form
                id="urlForm"
                class="row"
            >
                <input
                    id="urlInput"
                    class="input"
                    style="flex:1;min-width:260px"
                    placeholder="https://example.com/login"
                    required
                >
                <button
                    class="btn"
                    type="submit"
                >
                    Analyze URL
                </button>
            </form>
            <div id="analysis"></div>
        </div>
    `;
    document.getElementById(
        'urlForm'
    ).onsubmit = analyzeUrl;
}
// ============================================================
// LIVE URL ANALYSIS
// ============================================================
const CYBERLAB_ANALYSIS_PENDING_KEYS = new Map();
const CYBERLAB_ANALYSIS_IN_FLIGHT = new Map();

function cyberLabNormalizeAnalysisUrl(url) {
    return String(url || "").trim();
}

function cyberLabCreateIdempotencyKey() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
        return window.crypto.randomUUID();
    }
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
        const bytes = new Uint8Array(16);
        window.crypto.getRandomValues(bytes);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        const hex = Array.from(bytes, value =>
            value.toString(16).padStart(2, "0")
        ).join("");
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    }
    return `cyberlab-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 14)}`;
}

function cyberLabLockAnalysisSubmit(event, busy) {
    const form = event?.currentTarget?.tagName === "FORM"
        ? event.currentTarget
        : event?.target?.closest?.("form");
    if (!form) return;
    form.dataset.cyberlabBusy = busy ? "true" : "false";
    form.querySelectorAll('button[type="submit"], button:not([type])').forEach(button => {
        button.disabled = busy;
    });
}

async function cyberLabFetchAnalysis(url, body, options = {}) {
    const normalizedUrl = cyberLabNormalizeAnalysisUrl(url);
    if (!normalizedUrl) {
        throw new Error("Enter a URL to analyze.");
    }

    const active = CYBERLAB_ANALYSIS_IN_FLIGHT.get(normalizedUrl);
    if (active) {
        return active;
    }

    let key = options.reuseKey
        || CYBERLAB_ANALYSIS_PENDING_KEYS.get(normalizedUrl);
    if (!key) {
        key = cyberLabCreateIdempotencyKey();
    }
    CYBERLAB_ANALYSIS_PENDING_KEYS.set(normalizedUrl, key);

    const request = (async () => {
        let response;
        let data = null;

        for (let attempt = 0; attempt < 2; attempt += 1) {
            try {
                response = await fetch("/api/analyze", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "Idempotency-Key": key
                    },
                    body: JSON.stringify({
                        ...body,
                        url: normalizedUrl
                    })
                });
            } catch (error) {
                if (attempt === 0) {
                    continue;
                }
                throw new Error(
                    "The analysis request could not reach the server. "
                    + "Retrying will reuse the original request key."
                );
            }

            try {
                data = await response.json();
            } catch (_) {
                data = null;
            }

            if (response.status === 409) {
                CYBERLAB_ANALYSIS_PENDING_KEYS.delete(normalizedUrl);
                throw new Error(
                    data?.detail
                    || "This Idempotency-Key was already used for a different URL."
                );
            }

            if (response.status >= 500 && response.status <= 599 && attempt === 0) {
                continue;
            }

            if (response.status >= 500 && response.status <= 599) {
                throw new Error(
                    data?.detail
                    || "The analysis request did not complete. "
                    + "Retrying will reuse the original request key."
                );
            }

            if (!response.ok) {
                CYBERLAB_ANALYSIS_PENDING_KEYS.delete(normalizedUrl);
                throw new Error(
                    data?.detail
                    || `Analysis failed (${response.status}).`
                );
            }

            CYBERLAB_ANALYSIS_PENDING_KEYS.delete(normalizedUrl);
            return data;
        }

        throw new Error(
            "The analysis request did not complete. "
            + "Retrying will reuse the original request key."
        );
    })();

    CYBERLAB_ANALYSIS_IN_FLIGHT.set(normalizedUrl, request);
    try {
        return await request;
    } finally {
        CYBERLAB_ANALYSIS_IN_FLIGHT.delete(normalizedUrl);
    }
}

async function analyzeUrl(event) {
    event.preventDefault();
    cyberLabLockAnalysisSubmit(event, true);
    const box =
        document.getElementById(
            'analysis'
        );
    const url =
        document
        .getElementById(
            'urlInput'
        )
        .value
        .trim();
    box.innerHTML = `
        <div class="card">
            <h3>
                🔄 Investigation Running...
            </h3>
            <p>
                Analyzing URL structure...
            </p>
            <p>
                Performing DNS / IP OSINT...
            </p>
            <p>
                Checking domain registration...
            </p>
            <p>
                Checking SSL / TLS certificate...
            </p>
            <p>
                Checking threat intelligence...
            </p>
            <p>
                Running machine-learning model...
            </p>
            <p>
                Calculating risk score...
            </p>
            <p>
                Generating AI explanation...
            </p>
        </div>
    `;
    try {
        const data =
            await cyberLabFetchAnalysis(url, {});
        // ----------------------------------------------------
        // NEW BACKEND RESPONSE
        // ----------------------------------------------------
        const urlInfo =
            data.url || {};
        const urlAnalysis =
            data.url_analysis || {};
        const features =
            urlAnalysis.features || {};
        const osint =
            data.osint || {};
        const domain =
            data.domain || {};
        const ssl =
            data.ssl || {};
        const threat =
            data.threat_intelligence || {};
        const ml =
            data.machine_learning || {};
        const risk =
            data.risk || {};
        const siem =
            data.siem || {};
        const alertDecision =
            siem.alert_decision || {};
        const generatedAlerts =
            Array.isArray(siem.alerts)
            ? siem.alerts
            : [];
        const ai =
            data.ai_analysis || {};
        const correlation =
            data.correlation_summary || {};
        const analysisCoverage =
            data.analysis_coverage || {};
        const analysisStatus =
            data.analysis_status || {};
        // ----------------------------------------------------
        // DNS
        // ----------------------------------------------------
        const dns =
            osint.dns || {};
        const nsRecords =
            dns.ns_records
            || osint.ns_records
            || [];
        const mxRecords =
            dns.mx_records
            || osint.mx_records
            || [];
        const txtRecords =
            dns.txt_records
            || osint.txt_records
            || [];
        const aRecords =
            dns.a_records || [];
        const aaaaRecords =
            dns.aaaa_records || [];
        // ----------------------------------------------------
        // IP DETAILS
        // ----------------------------------------------------
        const ips =
            (
                osint.resolved_ips || []
            )
            .map(
                ip => `
                    <span class="pill">
                        ${esc(ip)}
                    </span>
                `
            )
            .join('')
            ||
            `
                <span class="muted">
                    No IP resolved
                </span>
            `;
        const ipDetails =
            (
                osint.ip_details || []
            )
            .map(
                item => `
                    <tr>
                        <td>
                            ${esc(item.ip)}
                        </td>
                        <td>
                            ${esc(
                                item.scope
                                || 'Unknown'
                            )}
                        </td>
                        <td>
                            ${esc(
                                item.reverse_dns
                                || 'Unavailable'
                            )}
                        </td>
                    </tr>
                `
            )
            .join('')
            ||
            `
                <tr>
                    <td colspan="3">
                        No IP intelligence available
                    </td>
                </tr>
            `;
        // ----------------------------------------------------
        // INDICATORS
        // ----------------------------------------------------
        const indicators =
            risk.indicators
            || urlAnalysis.indicators
            || [];
        const indicatorHtml =
            indicators.length
            ? indicators.map(
                indicator => `
                    <li>
                        ${esc(indicator)}
                    </li>
                `
            ).join('')
            : `
                <li>
                    No strong structural phishing
                    indicator detected.
                </li>
            `;
        // ----------------------------------------------------
        // RISK CONTRIBUTIONS
        // ----------------------------------------------------
        const contributions =
            risk.contributions || [];
        const contributionHtml =
            contributions.length
            ? contributions.map(
                item => `
                    <tr>
                        <td>
                            ${esc(item.source)}
                        </td>
                        <td>
                            ${esc(item.indicator)}
                        </td>
                        <td>
                            +${esc(item.points)}
                        </td>
                    </tr>
                `
            ).join('')
            : `
                <tr>
                    <td colspan="3">
                        No additional risk contributions.
                    </td>
                </tr>
            `;
        // ----------------------------------------------------
        // DOMAIN DATA
        // ----------------------------------------------------
        const domainAge =
            domain.domain_age_days != null
            ? `${
                esc(domain.domain_age_days)
              } days`
            : 'Unavailable';
        const domainStatus =
            Array.isArray(
                domain.status
            )
            ? domain.status
                .map(esc)
                .join(', ')
            : (
                domain.status
                || 'Unavailable'
            );
        // ----------------------------------------------------
        // SSL STATUS
        // ----------------------------------------------------
        let sslStatus =
            'Unavailable';
        const sslChecked =
            ssl.checked === true
            || ssl.lookup_performed === true;
        const sslValid =
            ssl.certificate_valid != null
            ? ssl.certificate_valid
            : ssl.valid;
        if (sslChecked) {
            sslStatus =
                sslValid === true
                ? 'Valid'
                : sslValid === false
                ? 'Validation failed'
                : 'Checked';
        }
        // ----------------------------------------------------
        // THREAT INTELLIGENCE
        // ----------------------------------------------------
        const threatAvailable =
            threat.lookup_performed === true
            && threat.status === 'Available';
        const malicious =
            threatAvailable
            ? (
                threat.malicious_detections
                ?? threat.malicious
            )
            : null;
        const suspicious =
            threatAvailable
            ? (
                threat.suspicious_detections
                ?? threat.suspicious
            )
            : null;
        // ----------------------------------------------------
        // FINAL RESULT
        // ----------------------------------------------------
        box.innerHTML = `
            <!-- ============================================
                 VERDICT
                 ============================================ -->
            <div class="result-head">
                <div>
                    <h2>
                        ${esc(
                            risk.verdict
                            || 'Analysis Complete'
                        )}
                    </h2>
                    <p>
                        ${esc(
                            urlInfo.host
                            || urlAnalysis.host
                            || ''
                        )}
                    </p>
                    <span class="badge">
                        ${esc(
                            risk.risk_level
                            || 'Unknown'
                        )}
                        Risk
                    </span>
                </div>
                <div class="score">
                    ${esc(
                        risk.risk_score
                        ?? '--'
                    )}
                </div>
            </div>
            <div
                class="grid"
                style="margin-top:16px"
            >
                <!-- ========================================
                     ML + RISK
                     ======================================== -->
                <div class="card">
                    <h3>
                        🤖 Risk & ML
                    </h3>
                    <div class="kv">
                        <div>
                            Risk Level
                        </div>
                        <div>
                            ${esc(
                                risk.risk_level
                                || 'Unknown'
                            )}
                        </div>
                        <div>
                            Risk Score
                        </div>
                        <div>
                            ${esc(
                                risk.risk_score
                                ?? '--'
                            )}/100
                        </div>
                        <div>
                            ML Probability
                        </div>
                        <div>
                            ${esc(
                                ml.phishing_probability
                                ?? '--'
                            )}%
                        </div>
                        <div>
                            ML Label
                        </div>
                        <div>
                            ${esc(
                                ml.model_label
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Model
                        </div>
                        <div>
                            ${esc(
                                ml.model_type
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Features
                        </div>
                        <div>
                            ${esc(
                                ml.feature_count
                                ?? '--'
                            )}
                        </div>
                    </div>
                </div>
                <div class="card">
                    <h3>
                        SIEM Alert Decision
                    </h3>
                    <p>
                        <b>
                            ${alertDecision.should_alert
                                ? 'Alert created'
                                : alertDecision.decision === 'no_alert'
                                ? 'No alert created'
                                : 'Decision unavailable'}
                        </b>
                    </p>
                    <p>
                        ${esc(
                            alertDecision.reason
                            || 'This analysis did not return a separate SIEM alert decision.'
                        )}
                    </p>
                    ${
                        generatedAlerts.length
                        ? `<p>Alert rule: ${esc(generatedAlerts[0].rule_id||'Unspecified')} · Severity: ${esc(generatedAlerts[0].severity||'Unspecified')}</p>`
                        : ''
                    }
                    <small>
                        Model classification and hybrid risk score are triage evidence,
                        not proof of malicious activity or alert severity.
                    </small>
                </div>
                <!-- ========================================
                     URL ANALYSIS
                     ======================================== -->
                <div class="card">
                    <h3>
                        🔗 URL Analysis
                    </h3>
                    <div class="kv">
                        <div>
                            Host
                        </div>
                        <div>
                            ${esc(
                                urlInfo.host
                                || urlAnalysis.host
                                || ''
                            )}
                        </div>
                        <div>
                            Registered Domain
                        </div>
                        <div>
                            ${esc(
                                urlAnalysis.registered_domain
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Scheme
                        </div>
                        <div>
                            ${esc(
                                urlAnalysis.scheme
                                || (
                                    features.uses_https
                                    ? 'https'
                                    : 'http'
                                )
                            )}
                        </div>
                        <div>
                            HTTPS
                        </div>
                        <div>
                            ${
                                features.uses_https
                                ? 'Yes'
                                : 'No'
                            }
                        </div>
                        <div>
                            URL Length
                        </div>
                        <div>
                            ${esc(
                                features.url_length
                                ?? '--'
                            )}
                        </div>
                        <div>
                            Host Length
                        </div>
                        <div>
                            ${esc(
                                features.host_length
                                ?? '--'
                            )}
                        </div>
                        <div>
                            Subdomains
                        </div>
                        <div>
                            ${esc(
                                features.subdomain_count
                                ?? '--'
                            )}
                        </div>
                        <div>
                            Path Depth
                        </div>
                        <div>
                            ${esc(
                                features.path_depth
                                ?? '--'
                            )}
                        </div>
                        <div>
                            Query Parameters
                        </div>
                        <div>
                            ${esc(
                                features.query_parameter_count
                                ?? '--'
                            )}
                        </div>
                        <div>
                            URL Entropy
                        </div>
                        <div>
                            ${esc(
                                features.url_entropy
                                ?? '--'
                            )}
                        </div>
                        <div>
                            Host Entropy
                        </div>
                        <div>
                            ${esc(
                                features.host_entropy
                                ?? '--'
                            )}
                        </div>
                        <div>
                            Punycode
                        </div>
                        <div>
                            ${
                                features.has_punycode
                                ? 'Detected'
                                : 'No'
                            }
                        </div>
                        <div>
                            URL Shortener
                        </div>
                        <div>
                            ${
                                features.has_shortener
                                ? 'Detected'
                                : 'No'
                            }
                        </div>
                        <div>
                            Brand Mismatch
                        </div>
                        <div>
                            ${esc(
                                features.brand_mismatch_count
                                ?? (
                                    features.has_brand_mismatch
                                    ? 1
                                    : 0
                                )
                            )}
                        </div>
                    </div>
                </div>
                <!-- ========================================
                     SUSPICIOUS INDICATORS
                     ======================================== -->
                <div class="card">
                    <h3>
                        ⚠️ Suspicious Indicators
                    </h3>
                    <ul>
                        ${indicatorHtml}
                    </ul>
                </div>
                <!-- ========================================
                     DNS
                     ======================================== -->
                <div class="card">
                    <h3>
                        🌐 DNS Intelligence
                    </h3>
                    <p>
                        <b>
                            Resolved IPs
                        </b>
                        <br>
                        ${ips}
                    </p>
                    <p>
                        <b>
                            A Records
                        </b>
                        <br>
                        ${
                            aRecords.length
                            ? aRecords
                                .slice(0, 5)
                                .map(esc)
                                .join('<br>')
                            : 'Unavailable'
                        }
                    </p>
                    <p>
                        <b>
                            AAAA Records
                        </b>
                        <br>
                        ${
                            aaaaRecords.length
                            ? aaaaRecords
                                .slice(0, 5)
                                .map(esc)
                                .join('<br>')
                            : 'Unavailable'
                        }
                    </p>
                    <p>
                        <b>
                            NS Records
                        </b>
                        <br>
                        ${
                            nsRecords.length
                            ? nsRecords
                                .slice(0, 5)
                                .map(esc)
                                .join('<br>')
                            : 'Unavailable'
                        }
                    </p>
                    <p>
                        <b>
                            MX Records
                        </b>
                        <br>
                        ${
                            mxRecords.length
                            ? mxRecords
                                .slice(0, 5)
                                .map(esc)
                                .join('<br>')
                            : 'Unavailable'
                        }
                    </p>
                    <p>
                        <b>
                            TXT Records
                        </b>
                        <br>
                        ${
                            txtRecords.length
                            ? txtRecords
                                .slice(0, 3)
                                .map(esc)
                                .join('<br>')
                            : 'Unavailable'
                        }
                    </p>
                </div>
                <!-- ========================================
                     IP OSINT
                     ======================================== -->
                <div class="card">
                    <h3>
                        🛰 IP OSINT
                    </h3>
                    <table class="table">
                        <tr>
                            <th>IP</th>
                            <th>Scope</th>
                            <th>Reverse DNS</th>
                        </tr>
                        ${ipDetails}
                    </table>
                </div>
                <!-- ========================================
                     DOMAIN / RDAP
                     ======================================== -->
                <div class="card">
                    <h3>
                        🌍 Domain / RDAP OSINT
                    </h3>
                    <div class="kv">
                        <div>
                            Registrar
                        </div>
                        <div>
                            ${esc(
                                domain.registrar
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Domain Age
                        </div>
                        <div>
                            ${esc(domainAge)}
                        </div>
                        <div>
                            Registered
                        </div>
                        <div>
                            ${esc(
                                domain.registration_date
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Expiration
                        </div>
                        <div>
                            ${esc(
                                domain.expiration_date
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Status
                        </div>
                        <div>
                            ${esc(
                                domainStatus
                            )}
                        </div>
                    </div>
                </div>
                <!-- ========================================
                     SSL
                     ======================================== -->
                <div class="card">
                    <h3>
                        🔐 SSL / TLS
                    </h3>
                    <div class="kv">
                        <div>
                            Certificate Status
                        </div>
                        <div>
                            ${esc(
                                sslStatus
                            )}
                        </div>
                        <div>
                            Issuer
                        </div>
                        <div>
                            ${esc(
                                ssl.issuer
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Subject
                        </div>
                        <div>
                            ${esc(
                                ssl.subject
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            TLS Version
                        </div>
                        <div>
                            ${esc(
                                ssl.tls_version
                                || ssl.version
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Cipher
                        </div>
                        <div>
                            ${esc(
                                ssl.tls_cipher
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Expiration
                        </div>
                        <div>
                            ${esc(
                                ssl.valid_until
                                || ssl.not_after
                                || ssl.expiry_date
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Days Remaining
                        </div>
                        <div>
                            ${esc(
                                ssl.days_remaining
                                ?? 'Unavailable'
                            )}
                        </div>
                    </div>
                </div>
                <!-- ========================================
                     THREAT INTELLIGENCE
                     ======================================== -->
                <div class="card">
                    <h3>
                        🛡 Threat Intelligence
                    </h3>
                    <div class="kv">
                        <div>
                            Status
                        </div>
                        <div>
                            ${esc(
                                threat.status
                                || 'Unavailable'
                            )}
                        </div>
                        <div>
                            Malicious
                        </div>
                        <div>
                            ${
                                malicious != null
                                ? esc(malicious)
                                : 'Unavailable'
                            }
                        </div>
                        <div>
                            Suspicious
                        </div>
                        <div>
                            ${
                                suspicious != null
                                ? esc(suspicious)
                                : 'Unavailable'
                            }
                        </div>
                        <div>
                            Harmless
                        </div>
                        <div>
                            ${esc(
                                threat.harmless
                                ?? 'Unavailable'
                            )}
                        </div>
                        <div>
                            Undetected
                        </div>
                        <div>
                            ${esc(
                                threat.undetected
                                ?? 'Unavailable'
                            )}
                        </div>
                        <div>
                            Reputation
                        </div>
                        <div>
                            ${esc(
                                threat.reputation
                                ?? 'Unavailable'
                            )}
                        </div>
                    </div>
                    ${
                        threat.configured === false
                        ? `
                            <p class="muted">
                                VirusTotal API is not configured.
                                Add VT_API_KEY to enable live
                                reputation lookup.
                            </p>
                        `
                        : ''
                    }
                </div>
                <!-- ========================================
                     AI EXPLANATION
                     ======================================== -->
                <div class="card">
                    <h3>
                        🧠 AI Security Analysis
                    </h3>
                    <p>
                        ${esc(
                            ai.explanation
                            || 'AI explanation unavailable.'
                        )}
                    </p>
                    <h4>
                        Recommendation
                    </h4>
                    <p>
                        ${esc(
                            ai.recommendation
                            || (
                                Array.isArray(ai.recommendations)
                                && ai.recommendations.length
                                ? ai.recommendations[0]
                                : 'Verify the URL independently before interacting with it.'
                            )
                        )}
                    </p>
                    ${
                        ai.engine
                        ? `
                            <p class="muted">
                                Engine:
                                ${esc(ai.engine)}
                            </p>
                        `
                        : ''
                    }
                </div>
            </div>
            <!-- ============================================
                 EXPLAINABLE RISK SCORE
                 ============================================ -->
            <div
                class="card"
                style="margin-top:16px"
            >
                <h3>
                    📊 Why This Risk Score?
                </h3>
                <table class="table">
                    <tr>
                        <th>
                            Source
                        </th>
                        <th>
                            Finding
                        </th>
                        <th>
                            Risk Points
                        </th>
                    </tr>
                    ${contributionHtml}
                </table>
                <div class="kv">
                    <div>
                        Evidence Score
                    </div>
                    <div>
                        ${esc(
                            risk.evidence_score
                            ?? '--'
                        )}
                    </div>
                    <div>
                        ML Probability
                    </div>
                    <div>
                        ${esc(
                            risk.ml_probability
                            ?? ml.phishing_probability
                            ?? '--'
                        )}%
                    </div>
                    <div>
                        Total Indicators
                    </div>
                    <div>
                        ${esc(
                            risk.total_indicators
                            ?? indicators.length
                        )}
                    </div>
                    <div>
                        Scoring Method
                    </div>
                    <div>
                        ${esc(
                            risk.scoring_method
                            || 'Hybrid correlation'
                        )}
                    </div>
                </div>
            </div>
            <div
                class="card"
                style="margin-top:16px"
            >
                <h3>🧩 Investigation Coverage</h3>
                <div class="kv">
                    <div>Coverage</div>
                    <div>
                        ${esc(
                            analysisCoverage.score
                            ?? risk.evidence_coverage?.score
                            ?? '--'
                        )}%
                    </div>
                    <div>Backend Version</div>
                    <div>
                        ${esc(
                            data.investigation?.backend_version
                            || 'Unavailable'
                        )}
                    </div>
                    <div>Threat Intel Evidence</div>
                    <div>
                        ${
                            analysisStatus.threat_intelligence === true
                            ? 'Available'
                            : 'Unavailable / no provider report'
                        }
                    </div>
                    <div>Top Correlated Findings</div>
                    <div>
                        ${
                            Array.isArray(
                                correlation.top_risk_contributors
                            )
                            && correlation.top_risk_contributors.length
                            ? correlation.top_risk_contributors
                                .slice(0, 3)
                                .map(item =>
                                    esc(
                                        item.indicator
                                        || item.source
                                        || 'Evidence'
                                    )
                                )
                                .join('<br>')
                            : 'No additional correlated findings'
                        }
                    </div>
                </div>
                ${
                    Array.isArray(
                        analysisCoverage.unavailable
                    )
                    && analysisCoverage.unavailable.length
                    ? `
                        <p class="muted">
                            Missing evidence:
                            ${analysisCoverage.unavailable
                                .map(esc)
                                .join(', ')}
                        </p>
                    `
                    : ''
                }
            </div>
            <p class="muted">
                ${esc(
                    data.disclaimer
                    || 'Educational and defensive analysis only.'
                )}
            </p>
        `;
        toast(
            `Analysis complete: ${
                risk.risk_level
                || 'Unknown'
            } risk`
        );
    } catch (
        error
    ) {
        box.innerHTML = `
            <div class="clue bad">
                <b>
                    Analysis failed.
                </b>
                <br>
                ${esc(error.message)}
            </div>
        `;
    } finally {
        cyberLabLockAnalysisSubmit(event, false);
    }
}
// ============================================================
// HTML ESCAPING
// ============================================================
function esc(value) {
    return String(
        value ?? ''
    ).replace(
        /[&<>"']/g,
        character => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;'
        }[character])
    );
}
// ============================================================
// XSS SIMULATOR
// ============================================================
function renderXss() {
    setTitle(
        'XSS Simulator',
        'Compare unsafe interpretation with safely escaped output.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card stack">
            <h2>
                Safe XSS Demonstration
            </h2>
            <input
                id="xssIn"
                class="input"
                value='<b>Hello</b> <script>alert("x")</script>'
            >
            <div class="two">
                <div>
                    <h3>
                        ❌ Unsafe Source
                    </h3>
                    <div
                        id="unsafe"
                        class="unsafe-box"
                    ></div>
                </div>
                <div>
                    <h3>
                        ✅ Safe Escaped Output
                    </h3>
                    <div
                        id="safe"
                        class="safe-box"
                    ></div>
                </div>
            </div>
            <p class="muted">
                No JavaScript from the input is executed.
            </p>
        </div>
    `;
    const input =
        document.getElementById(
            'xssIn'
        );
    input.oninput =
        updateXss;
    updateXss();
}
function updateXss() {
    const value =
        document.getElementById(
            'xssIn'
        ).value;
    document.getElementById(
        'unsafe'
    ).textContent = `
A vulnerable application might interpret:
${value}
`;
    document.getElementById(
        'safe'
    ).textContent = value;
}
// ============================================================
// SQL INJECTION SIMULATOR
// ============================================================
function renderSqli() {
    setTitle(
        'SQL Injection Simulator',
        'Mock login behavior using fictional in-memory examples only.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="two">
            <div class="card stack">
                <h2>
                    Mock Login
                </h2>
                <input
                    id="sqlUser"
                    class="input"
                    placeholder="Username"
                    value="admin"
                >
                <input
                    id="sqlPass"
                    class="input"
                    placeholder="Password"
                    value="' OR '1'='1"
                >
                <button
                    class="btn"
                    onclick="mockLogin()"
                >
                    Login
                </button>
                <div id="sqlRes"></div>
            </div>
            <div class="card">
                <h3>
                    Concept
                </h3>
                <div
                    id="query"
                    class="code"
                >
                    SELECT * FROM users
                    WHERE username=?
                    AND password=?
                </div>
                <p>
                    Real applications should use
                    parameterized queries.
                    This simulator never sends SQL
                    to a real database.
                </p>
            </div>
        </div>
    `;
}
window.mockLogin = () => {
    const username =
        document.getElementById(
            'sqlUser'
        ).value;
    const password =
        document.getElementById(
            'sqlPass'
        ).value;
    const looksSuspicious =
        /('|\"|--|\bor\b|\bunion\b)/i
        .test(
            `${password} ${username}`
        );
    document.getElementById(
        'query'
    ).textContent = `
Unsafe conceptual query:
SELECT * FROM users
WHERE username='${username.replaceAll("'", "''")}'
AND password='${password.replaceAll("'", "''")}'
`;
    document.getElementById(
        'sqlRes'
    ).innerHTML = looksSuspicious
    ? `
        <div class="clue bad">
            <b>
                Injection-like pattern detected.
            </b>
            A vulnerable concatenated query could
            be manipulated. Parameterized queries
            prevent this.
        </div>
    `
    : `
        <div class="clue">
            Mock login rejected.
            No real database is queried.
        </div>
    `;
};
// ============================================================
// PASSWORD STRENGTH
// ============================================================
function renderPassword() {
    setTitle(
        'Password Strength Lab',
        'Estimate password entropy and improvement tips locally.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card stack">
            <input
                id="pw"
                type="password"
                class="input"
                placeholder="Type a sample password"
            >
            <div class="bar">
                <span id="pwBar"></span>
            </div>
            <div id="pwOut">
                Strength: —
            </div>
        </div>
    `;
    document.getElementById(
        'pw'
    ).oninput =
        scorePw;
}
function scorePw() {
    const password =
        document.getElementById(
            'pw'
        ).value;
    let pool = 0;
    if (/[a-z]/.test(password)) {
        pool += 26;
    }
    if (/[A-Z]/.test(password)) {
        pool += 26;
    }
    if (/\d/.test(password)) {
        pool += 10;
    }
    if (/[^A-Za-z0-9]/.test(password)) {
        pool += 32;
    }
    const bits =
        password.length && pool
        ? Math.round(
            password.length
            * Math.log2(pool)
        )
        : 0;
    const score =
        Math.min(
            100,
            Math.round(bits)
        );
    const level =
        score >= 80
        ? 'Strong'
        : score >= 60
        ? 'Good'
        : score >= 40
        ? 'Fair'
        : score >= 25
        ? 'Weak'
        : 'Very Weak';
    document.getElementById(
        'pwBar'
    ).style.width =
        `${score}%`;
    document.getElementById(
        'pwOut'
    ).innerHTML = `
        <b>
            ${level}
        </b>
        • Estimated entropy:
        ${bits} bits
        <br>
        <span class="muted">
            Use 14+ characters, unique passwords,
            and MFA. Entropy is an estimate.
        </span>
    `;
}
// ============================================================
// MALWARE DEMO
// ============================================================
function renderMalware() {
    setTitle(
        'Malware Demo',
        'Fictional scan-and-quarantine visualization.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card">
            <div
                id="term"
                class="terminal"
            >
                Ready. This is a fictional scan.
            </div>
            <div
                class="row"
                style="margin-top:12px"
            >
                <button
                    class="btn"
                    onclick="malScan()"
                >
                    Run Demo Scan
                </button>
                <button
                    class="btn secondary"
                    onclick="
                        document.getElementById(
                            'term'
                        ).textContent =
                        'Ready. This is a fictional scan.'
                    "
                >
                    Reset
                </button>
            </div>
        </div>
    `;
}
window.malScan = () => {
    const lines = [
        '[00:00] Initializing safe demonstration...',
        '[00:01] Scanning fictional process list...',
        '[00:02] Suspicious item: demo_payload.bin',
        '[00:03] Hash reputation: simulated malicious indicator',
        '[00:04] Action: isolate fictional endpoint',
        '[00:05] Quarantine: demo_payload.bin',
        '[00:06] Status: contained (simulation complete)'
    ];
    let index = 0;
    const terminal =
        document.getElementById(
            'term'
        );
    terminal.textContent = '';
    const timer =
        setInterval(
            () => {
                terminal.textContent +=
                    lines[index++] + '\n';
                if (
                    index ===
                    lines.length
                ) {
                    clearInterval(
                        timer
                    );
                }
            },
            350
        );
};
// ============================================================
// VIRUS VISUALIZER
// ============================================================
function renderVirus() {
    setTitle(
        'Virus Visualizer',
        'Conceptual infection-spread animation.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card">
            <div
                id="vg"
                class="virus-grid"
            ></div>
            <div
                class="row"
                style="margin-top:14px"
            >
                <button
                    class="btn danger"
                    onclick="spreadVirus()"
                >
                    Simulate Spread
                </button>
                <button
                    class="btn secondary"
                    onclick="resetVirus()"
                >
                    Reset
                </button>
            </div>
            <p class="muted">
                Each square is fictional.
                No system files are involved.
            </p>
        </div>
    `;
    resetVirus();
}
window.resetVirus = () => {
    const grid =
        document.getElementById(
            'vg'
        );
    grid.innerHTML =
        Array.from(
            {
                length: 96
            },
            (_, index) => `
                <div
                    class="cell ${
                        index === 0
                        ? 'infected'
                        : 'safe'
                    }"
                ></div>
            `
        ).join('');
};
window.spreadVirus = () => {
    const cells =
        [
            ...document.querySelectorAll(
                '.cell'
            )
        ];
    let index = 1;
    const timer =
        setInterval(
            () => {
                for (
                    let count = 0;
                    count < 3 &&
                    index < cells.length;
                    count++,
                    index++
                ) {
                    cells[
                        index
                    ].classList.remove(
                        'safe'
                    );
                    cells[
                        index
                    ].classList.add(
                        'infected'
                    );
                }
                if (
                    index >=
                    cells.length
                ) {
                    clearInterval(
                        timer
                    );
                }
            },
            100
        );
};
// ============================================================
// RANSOMWARE DEMO
// ============================================================
function renderRansom() {
    setTitle(
        'Ransomware Demo',
        'Fake locked-screen awareness demonstration.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card">
            <h2>
                Ransomware Awareness
            </h2>
            <p>
                This demonstration shows what a
                ransom message may look like without
                encrypting or modifying any file.
            </p>
            <button
                class="btn danger"
                onclick="startRansom()"
            >
                Start Fake Lock Screen
            </button>
            <h3>
                Defenses
            </h3>
            <p>
                Offline backups • patching • MFA •
                least privilege • endpoint protection •
                phishing awareness
            </p>
        </div>
    `;
}
window.startRansom = () => {
    const overlay =
        document.createElement(
            'div'
        );
    overlay.className =
        'ransom';
    overlay.id =
        'ransom';
    overlay.innerHTML = `
        <div class="box">
            <h1>
                🔒 FILES LOCKED —
                SIMULATION ONLY
            </h1>
            <p>
                No file has been changed.
                This is an educational visualization.
            </p>
            <h2 id="count">
                00:30
            </h2>
            <button
                class="btn"
                onclick="
                    document
                    .getElementById(
                        'ransom'
                    )
                    .remove()
                "
            >
                Exit Simulation
            </button>
        </div>
    `;
    document.body.appendChild(
        overlay
    );
    let seconds = 30;
    const timer =
        setInterval(
            () => {
                const counter =
                    document.getElementById(
                        'count'
                    );
                if (!counter) {
                    clearInterval(
                        timer
                    );
                    return;
                }
                seconds--;
                counter.textContent =
                    `00:${
                        String(
                            seconds
                        ).padStart(
                            2,
                            '0'
                        )
                    }`;
                if (
                    seconds <= 0
                ) {
                    clearInterval(
                        timer
                    );
                }
            },
            1000
        );
};
// ============================================================
// SOCIAL ENGINEERING TRAINER
// ============================================================
function renderSocial() {
    setTitle(
        'Social Engineering Trainer',
        'Practice recognizing manipulation tactics across 12 scenarios.'
    );
    S.social =
        Math.min(
            S.social,
            socialScenarios.length - 1
        );
    const scenario =
        socialScenarios[
            S.social
        ];
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card stack">
            <div class="row">
                <span class="badge">
                    Scenario ${
                        S.social + 1
                    }/${
                        socialScenarios.length
                    }
                </span>
                <span>
                    Score:
                    ${S.socialScore}
                </span>
            </div>
            <div class="scenario">
                ${scenario[0]}
            </div>
            <button
                class="btn secondary"
                onclick="socialAns(true)"
            >
                ${scenario[1]}
            </button>
            <button
                class="btn secondary"
                onclick="socialAns(false)"
            >
                ${scenario[2]}
            </button>
            <div id="socFeed"></div>
        </div>
    `;
}
window.socialAns = (
    correct
) => {
    if (correct) {
        S.socialScore++;
    }
    const feedback =
        document.getElementById(
            'socFeed'
        );
    feedback.innerHTML = `
        <div
            class="clue ${
                correct
                ? 'ok'
                : 'bad'
            }"
        >
            ${
                correct
                ? 'Correct: verify independently and follow approved process.'
                : 'Risky choice: social engineering relies on pressure, trust, fear, or urgency.'
            }
        </div>
    `;
    setTimeout(
        () => {
            S.social =
                (
                    S.social + 1
                )
                % socialScenarios.length;
            renderSocial();
        },
        700
    );
};
// ============================================================
// WEAK PASSWORDS
// ============================================================
function renderWeak() {
    setTitle(
        'Weak Passwords',
        'Compare weak password patterns with stronger alternatives.'
    );
    const rows = [
        [
            '123456',
            'Very weak',
            'Long unique passphrase'
        ],
        [
            'password',
            'Very weak',
            'Random password manager value'
        ],
        [
            'Student@123',
            'Predictable pattern',
            'Unrelated words + length + uniqueness'
        ],
        [
            'Company2026!',
            'Guessable context',
            'Unique 16+ character password'
        ]
    ];
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="card">
            <table class="table">
                <tr>
                    <th>Example</th>
                    <th>Issue</th>
                    <th>Better Approach</th>
                </tr>
                ${
                    rows.map(
                        row => `
                            <tr>
                                <td>
                                    ${row[0]}
                                </td>
                                <td>
                                    ${row[1]}
                                </td>
                                <td>
                                    ${row[2]}
                                </td>
                            </tr>
                        `
                    ).join('')
                }
            </table>
            <p class="muted">
                Examples are fictional.
                Do not enter your real password.
            </p>
        </div>
    `;
}
// ============================================================
// DATA LEAKAGE ESTIMATOR
// ============================================================
function renderLeak() {
    setTitle(
        'Data Leakage Estimator',
        'See how security controls affect a simple awareness risk score.'
    );
    const items = [
        [
            'mfa',
            'MFA enabled',
            20
        ],
        [
            'encrypt',
            'Device/data encryption',
            15
        ],
        [
            'updates',
            'Automatic security updates',
            15
        ],
        [
            'sharing',
            'Restricted public sharing',
            20
        ],
        [
            'backup',
            'Protected backups',
            10
        ],
        [
            'lock',
            'Screen lock enabled',
            10
        ],
        [
            'training',
            'Phishing awareness training',
            10
        ]
    ];
    document.getElementById(
        'content'
    ).innerHTML = `
        <div class="two">
            <div class="card">
                ${
                    items.map(
                        ([id, label, value]) => `
                            <label class="toggle">
                                <span>
                                    ${label}
                                </span>
                                <input
                                    type="checkbox"
                                    class="leak"
                                    value="${value}"
                                    onchange="leakScore()"
                                >
                            </label>
                        `
                    ).join('')
                }
            </div>
            <div class="card">
                <div class="muted">
                    Estimated Leakage Risk
                </div>
                <div
                    id="leakScore"
                    class="metric bad"
                >
                    100%
                </div>
                <p class="muted">
                    Awareness estimator only.
                    This is not a compliance audit.
                </p>
            </div>
        </div>
    `;
}
window.leakScore = () => {
    const reduction =
        [
            ...document.querySelectorAll(
                '.leak:checked'
            )
        ]
        .reduce(
            (
                total,
                element
            ) =>
                total
                + Number(
                    element.value
                ),
            0
        );
    const risk =
        Math.max(
            0,
            100 - reduction
        );
    const element =
        document.getElementById(
            'leakScore'
        );
    element.textContent =
        `${risk}%`;
    element.className =
        'metric '
        + (
            risk <= 30
            ? 'ok'
            : risk <= 60
            ? 'warn'
            : 'bad'
        );
};
// ============================================================
// FINAL QUIZ
// ============================================================
const quiz = [
    [
        'What is the strongest phishing red flag?',
        [
            'Company logo',
            'Urgent request to use a strange login link',
            'Long signature',
            'Formal greeting'
        ],
        1
    ],
    [
        'Best SQL injection defense?',
        [
            'Parameterized queries',
            'Hide URL',
            'Disable cookies',
            'Rename tables'
        ],
        0
    ],
    [
        'Best XSS defense among these?',
        [
            'Output encoding/escaping',
            'Short passwords',
            'Open ports',
            'Disable backups'
        ],
        0
    ],
    [
        'What should you do with an unexpected OTP request?',
        [
            'Share it',
            'Verify independently and never disclose OTP',
            'Post it in chat',
            'Ignore MFA'
        ],
        1
    ],
    [
        'Best password practice?',
        [
            'Reuse one complex password',
            'Unique long passwords + MFA',
            'Use your birth year',
            'Keep default passwords'
        ],
        1
    ],
    [
        'Suspicious QR code asks for corporate login. Best action?',
        [
            'Scan immediately',
            'Use official network/service route instead',
            'Share it widely',
            'Disable browser warnings'
        ],
        1
    ],
    [
        'Ransomware resilience includes:',
        [
            'Offline backups',
            'No patching',
            'Shared admin accounts',
            'Opening unknown attachments'
        ],
        0
    ],
    [
        'A low-risk URL score means:',
        [
            'Guaranteed safe',
            'Still requires normal caution',
            'Always malicious',
            'No HTTPS needed'
        ],
        1
    ],
    [
        'Why use OSINT in phishing analysis?',
        [
            'Gather public domain/DNS/IP context',
            'Steal credentials',
            'Run ransomware',
            'Bypass authentication'
        ],
        0
    ],
    [
        'What should AI explanation do?',
        [
            'Explain indicators and recommendations',
            'Execute attacks',
            'Collect passwords',
            'Disable security tools'
        ],
        0
    ]
];
// ============================================================
// QUIZ RENDER
// ============================================================
function renderQuiz() {
    setTitle(
        'Final Quiz + Certificate',
        'Complete the 10-question assessment.'
    );
    document.getElementById(
        'content'
    ).innerHTML = `
        <form
            id="quizForm"
            class="stack"
        >
            ${
                quiz.map(
                    (
                        question,
                        index
                    ) => `
                        <div class="card">
                            <b>
                                ${index + 1}.
                                ${question[0]}
                            </b>
                            ${
                                question[1]
                                .map(
                                    (
                                        answer,
                                        answerIndex
                                    ) => `
                                        <label class="toggle">
                                            <span>
                                                ${answer}
                                            </span>
                                            <input
                                                type="radio"
                                                name="q${index}"
                                                value="${answerIndex}"
                                            >
                                        </label>
                                    `
                                )
                                .join('')
                            }
                        </div>
                    `
                ).join('')
            }
            <button class="btn">
                Submit Quiz
            </button>
        </form>
        <div id="quizResult"></div>
    `;
    document.getElementById(
        'quizForm'
    ).onsubmit =
        gradeQuiz;
}
// ============================================================
// QUIZ GRADING
// ============================================================
function gradeQuiz(
    event
) {
    event.preventDefault();
    let score = 0;
    quiz.forEach(
        (
            question,
            index
        ) => {
            const selected =
                document.querySelector(
                    `input[name=q${index}]:checked`
                );
            if (
                selected
                && Number(
                    selected.value
                ) === question[2]
            ) {
                score++;
            }
        }
    );
    S.quizScore =
        `${score}/10`;
    save();
    document.getElementById(
        'quizResult'
    ).innerHTML = `
        <div class="cert">
            <h2>
                Certificate of Completion
            </h2>
            <p>
                This certifies that
            </p>
            <input
                id="certName"
                class="input"
                placeholder="Enter your name"
                value="Anjali Shete"
            >
            <h3>
                completed the
                AI-Powered Cybersecurity Simulator
            </h3>
            <p>
                Quiz score:
                <b>
                    ${score}/10
                </b>
            </p>
            <button
                class="btn"
                type="button"
                onclick="downloadCert(${score})"
            >
                Download Certificate
            </button>
        </div>
    `;
    toast(
        `Quiz score: ${score}/10`
    );
}
// ============================================================
// CERTIFICATE DOWNLOAD
// ============================================================
window.downloadCert = (
    score
) => {
    const name =
        (
            document
            .getElementById(
                'certName'
            )
            .value
            || 'Student'
        )
        .replace(
            /[<>&]/g,
            ''
        );
    const date =
        new Date()
        .toLocaleDateString();
    const svg = `
        <svg
            xmlns="http://www.w3.org/2000/svg"
            width="1200"
            height="800"
        >
            <rect
                width="100%"
                height="100%"
                fill="#f8fbff"
            />
            <rect
                x="35"
                y="35"
                width="1130"
                height="730"
                fill="none"
                stroke="#2563eb"
                stroke-width="10"
            />
            <text
                x="600"
                y="190"
                text-anchor="middle"
                font-family="Arial"
                font-size="54"
                font-weight="700"
                fill="#142235"
            >
                Certificate of Completion
            </text>
            <text
                x="600"
                y="290"
                text-anchor="middle"
                font-family="Arial"
                font-size="28"
                fill="#40556c"
            >
                This certifies that
            </text>
            <text
                x="600"
                y="380"
                text-anchor="middle"
                font-family="Arial"
                font-size="48"
                font-weight="700"
                fill="#2563eb"
            >
                ${name}
            </text>
            <text
                x="600"
                y="465"
                text-anchor="middle"
                font-family="Arial"
                font-size="28"
                fill="#142235"
            >
                completed the AI-Powered Cybersecurity Simulator
            </text>
            <text
                x="600"
                y="535"
                text-anchor="middle"
                font-family="Arial"
                font-size="26"
                fill="#40556c"
            >
                Quiz Score: ${score}/10
            </text>
            <text
                x="600"
                y="620"
                text-anchor="middle"
                font-family="Arial"
                font-size="22"
                fill="#40556c"
            >
                ${date}
            </text>
        </svg>
    `;
    const anchor =
        document.createElement(
            'a'
        );
    anchor.href =
        URL.createObjectURL(
            new Blob(
                [svg],
                {
                    type:
                        'image/svg+xml'
                }
            )
        );
    anchor.download =
        'CyberLab_AI_Certificate.svg';
    anchor.click();
    URL.revokeObjectURL(
        anchor.href
    );
};
// ============================================================
// RENDERER MAPPING
// ============================================================
const renderers = {
    dashboard:
        renderDashboard,
    phishing:
        renderPhishing,
    investigator:
        renderInvestigator,
    xss:
        renderXss,
    sqli:
        renderSqli,
    password:
        renderPassword,
    malware:
        renderMalware,
    virus:
        renderVirus,
    ransomware:
        renderRansom,
    social:
        renderSocial,
    weak:
        renderWeak,
    leakage:
        renderLeak,
    quiz:
        renderQuiz
};
// ============================================================
// CYBERLAB ARENA - HANDS-ON ROOM EXPERIENCE UPGRADE
// ============================================================
//
// This layer keeps the existing safe simulators and the live
// AI/OSINT phishing backend, but presents them as task-driven
// cyber training rooms with XP, missions, objectives, hints,
// evidence panels and completion tracking.
//
// ============================================================
const ARENA_ROOMS = {
    phishing: {
        code: "ROOM-01",
        title: "Phishing Triage",
        difficulty: "Easy",
        xp: 120,
        scenario: "You are a junior SOC analyst reviewing a suspicious employee inbox. Classify the message, identify the strongest evidence, and decide the safest next action.",
        tasks: [
            "Review the sender, subject, body and destination",
            "Classify at least one message",
            "Inspect the phishing clue walkthrough",
            "Open the AI investigator for a suspicious URL"
        ]
    },
    investigator: {
        code: "ROOM-02",
        title: "AI / OSINT URL Investigation",
        difficulty: "Medium",
        xp: 220,
        scenario: "A user reported a suspicious login URL. Build a passive evidence package using URL structure, DNS, IP, RDAP, TLS, threat intelligence and the trained ML model.",
        tasks: [
            "Submit a suspicious or test URL",
            "Review URL and DNS evidence",
            "Review domain and TLS intelligence",
            "Interpret ML probability and final risk score"
        ]
    },
    xss: {
        code: "ROOM-03",
        title: "Web Security: XSS",
        difficulty: "Easy",
        xp: 140,
        scenario: "A fictional support portal reflects user-controlled text. Compare unsafe interpretation with escaped rendering and identify the correct defensive control.",
        tasks: [
            "Modify the sample input",
            "Observe the unsafe-source representation",
            "Compare with escaped output",
            "Confirm the defensive lesson"
        ]
    },
    sqli: {
        code: "ROOM-04",
        title: "Web Security: SQL Injection",
        difficulty: "Medium",
        xp: 180,
        scenario: "A fictional login form is being tested in a local mock environment. Identify injection-like input and compare unsafe string building with parameterized queries.",
        tasks: [
            "Inspect the mock login form",
            "Submit an injection-like pattern",
            "Review the conceptual query",
            "Identify parameterized queries as the defense"
        ]
    },
    password: {
        code: "ROOM-05",
        title: "Credential Defense",
        difficulty: "Easy",
        xp: 100,
        scenario: "Assess sample passwords locally. Your goal is to understand entropy, length, character variety and practical account protection.",
        tasks: [
            "Enter a sample password",
            "Reach at least Fair strength",
            "Review estimated entropy",
            "Apply the recommended password practices"
        ]
    },
    malware: {
        code: "ROOM-06",
        title: "Malware Triage",
        difficulty: "Medium",
        xp: 170,
        scenario: "A fictional endpoint has raised a malware alert. Follow a safe static triage workflow and contain the simulated item without executing any malware.",
        tasks: [
            "Start the simulated scan",
            "Identify the suspicious sample",
            "Observe the containment action",
            "Confirm the endpoint is contained"
        ]
    },
    virus: {
        code: "ROOM-07",
        title: "Propagation & Containment",
        difficulty: "Medium",
        xp: 160,
        scenario: "A conceptual infection begins on one host. Observe spread across fictional nodes, then reset the environment and think about isolation and patching.",
        tasks: [
            "Identify the initially infected node",
            "Run the propagation simulation",
            "Observe multiple infected nodes",
            "Reset the lab environment"
        ]
    },
    ransomware: {
        code: "ROOM-08",
        title: "Ransomware Response",
        difficulty: "Medium",
        xp: 180,
        scenario: "A fictional workstation displays a ransomware-style lock screen. Practice recognizing the incident and review safe containment and recovery defenses.",
        tasks: [
            "Start the fake incident",
            "Inspect the ransom-screen indicators",
            "Review containment defenses",
            "Close the simulated incident"
        ]
    },
    social: {
        code: "ROOM-09",
        title: "Social Engineering Defense",
        difficulty: "Easy",
        xp: 120,
        scenario: "Work through human-focused attack scenarios involving urgency, authority, impersonation and unsafe requests.",
        tasks: [
            "Read the current scenario",
            "Choose a response",
            "Complete multiple scenarios",
            "Use independent verification as the core defense"
        ]
    },
    weak: {
        code: "ROOM-10",
        title: "Weak Credential Patterns",
        difficulty: "Easy",
        xp: 90,
        scenario: "Review predictable password patterns and map each one to a safer replacement strategy.",
        tasks: [
            "Review predictable examples",
            "Compare stronger alternatives",
            "Identify reuse and pattern risks",
            "Adopt unique credentials and MFA"
        ]
    },
    leakage: {
        code: "ROOM-11",
        title: "Data Exposure Control",
        difficulty: "Medium",
        xp: 130,
        scenario: "Tune security controls for a fictional organization and observe how defensive controls affect the awareness risk score.",
        tasks: [
            "Review available controls",
            "Enable protective controls",
            "Observe the risk score change",
            "Reach a lower exposure state"
        ]
    },
    quiz: {
        code: "FINAL",
        title: "Final Cyber Challenge",
        difficulty: "Mixed",
        xp: 300,
        scenario: "Complete the final assessment using knowledge gained across the rooms. Questions are generated dynamically and avoid exact repeats.",
        tasks: [
            "Answer all final questions",
            "Submit the assessment",
            "Review your score",
            "Generate the completion certificate"
        ]
    }
};
const ARENA_KEY = "cyberlabArenaState";
function arenaLoadState() {
    try {
        const saved = JSON.parse(localStorage.getItem(ARENA_KEY) || "{}");
        return {
            xp: Number(saved.xp || 0),
            completed: saved.completed || {},
            roomTasks: saved.roomTasks || {},
            hints: Number(saved.hints || 0)
        };
    } catch {
        return { xp: 0, completed: {}, roomTasks: {}, hints: 0 };
    }
}
const ARENA = arenaLoadState();
function arenaSaveState() {
    localStorage.setItem(ARENA_KEY, JSON.stringify(ARENA));
}
function arenaInjectStyles() {
    if (document.getElementById("arenaStyles")) return;
    const style = document.createElement("style");
    style.id = "arenaStyles";
    style.textContent = `
        .arena-topbar{
            display:flex;align-items:center;justify-content:space-between;
            gap:14px;padding:12px 16px;margin-bottom:16px;
            border:1px solid var(--border,#29445e);border-radius:14px;
            background:linear-gradient(180deg,rgba(40,70,100,.18),rgba(10,20,32,.16));
        }
        .arena-brandline{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
        .arena-chip{
            border:1px solid var(--border,#29445e);border-radius:999px;
            padding:6px 10px;font-size:13px;background:rgba(75,160,255,.08)
        }
        .arena-layout{
            display:grid;grid-template-columns:minmax(0,1fr) 320px;gap:16px;align-items:start
        }
        .arena-workspace{min-width:0}
        .arena-side{
            position:sticky;top:14px;border:1px solid var(--border,#29445e);
            border-radius:16px;padding:16px;background:var(--card,#0f2032)
        }
        .arena-room-head{
            border:1px solid var(--border,#29445e);border-radius:16px;padding:18px;
            margin-bottom:16px;background:linear-gradient(135deg,rgba(75,160,255,.12),rgba(31,203,155,.06))
        }
        .arena-room-code{
            text-transform:uppercase;letter-spacing:.12em;font-size:12px;
            opacity:.75;margin-bottom:5px
        }
        .arena-room-title{font-size:26px;font-weight:800;margin:0 0 8px}
        .arena-room-meta{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 0}
        .arena-scenario{
            margin-top:14px;padding:12px 14px;border-left:3px solid #4aa3ff;
            background:rgba(74,163,255,.07);border-radius:8px;line-height:1.55
        }
        .arena-task{
            display:flex;gap:10px;align-items:flex-start;padding:10px 0;
            border-bottom:1px solid rgba(120,150,180,.16);font-size:14px
        }
        .arena-task:last-child{border-bottom:0}
        .arena-task button{
            width:24px;height:24px;min-width:24px;border-radius:50%;
            border:1px solid #44617d;background:#10243a;color:#d9ecff;cursor:pointer
        }
        .arena-task.done button{background:#24b47e;border-color:#24b47e;color:white}
        .arena-task.done span{text-decoration:line-through;opacity:.7}
        .arena-progress-track{
            height:8px;background:#14283c;border-radius:20px;overflow:hidden;margin:10px 0 14px
        }
        .arena-progress-fill{height:100%;background:linear-gradient(90deg,#4aa3ff,#32c99a)}
        .arena-hint{
            margin-top:14px;padding:12px;border:1px dashed #4b6a87;border-radius:10px;
            font-size:13px;line-height:1.45
        }
        .arena-hint.hidden{display:none}
        .arena-dashboard-hero{
            border:1px solid var(--border,#29445e);border-radius:18px;padding:22px;
            background:linear-gradient(135deg,rgba(75,160,255,.15),rgba(31,203,155,.08));
            margin-bottom:18px
        }
        .arena-path{
            display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:14px
        }
        .arena-room-card{
            border:1px solid var(--border,#29445e);border-radius:16px;padding:16px;
            background:var(--card,#0f2032);transition:.2s transform,.2s border-color
        }
        .arena-room-card:hover{transform:translateY(-2px);border-color:#4aa3ff}
        .arena-room-card h3{margin:8px 0}
        .arena-room-card p{min-height:54px}
        .arena-room-card .room-footer{
            display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:14px
        }
        .arena-terminal-title{
            font-family:ui-monospace,SFMono-Regular,Consolas,monospace;
            font-size:12px;opacity:.7;margin-bottom:6px
        }
        @media(max-width:980px){
            .arena-layout{grid-template-columns:1fr}
            .arena-side{position:relative;top:0}
        }
    `;
    document.head.appendChild(style);
}
function arenaRoomTaskState(roomId) {
    const room = ARENA_ROOMS[roomId];
    if (!room) return [];
    if (!Array.isArray(ARENA.roomTasks[roomId])) {
        ARENA.roomTasks[roomId] = room.tasks.map(() => false);
    }
    return ARENA.roomTasks[roomId];
}
function arenaTaskProgress(roomId) {
    const states = arenaRoomTaskState(roomId);
    const done = states.filter(Boolean).length;
    return { done, total: states.length, percent: states.length ? Math.round(done / states.length * 100) : 0 };
}
function arenaCompleteTask(roomId, index) {
    const room = ARENA_ROOMS[roomId];
    if (!room) return;
    const states = arenaRoomTaskState(roomId);
    if (index < 0 || index >= states.length || states[index]) return;
    states[index] = true;
    ARENA.roomTasks[roomId] = states;
    const progress = arenaTaskProgress(roomId);
    if (progress.done === progress.total && !ARENA.completed[roomId]) {
        toast('All room tasks complete. Discover and submit the flag to earn XP.');
    }
    arenaSaveState();
    arenaRefreshTaskPanel(roomId);
}
window.arenaCompleteTask = arenaCompleteTask;
function arenaHint(roomId) {
    const hints = {
        phishing: "Focus on sender-domain mismatch, urgency, credential requests and suspicious destinations.",
        investigator: "Treat ML as one signal. Correlate it with domain age, DNS, TLS and reputation evidence.",
        xss: "The key defense is context-aware output encoding/escaping. Never execute user-controlled script content.",
        sqli: "The secure pattern is parameterized queries. Keep user input separate from the SQL statement.",
        password: "Length and uniqueness matter more than small predictable substitutions.",
        malware: "Safe triage starts with metadata, hashes, strings and containment—not execution.",
        virus: "Isolation reduces propagation. Patching and segmentation reduce reachable attack surface.",
        ransomware: "Contain first, preserve evidence, verify backups, and recover through trusted procedures.",
        social: "Verify identity through an independent trusted channel before taking sensitive action.",
        weak: "Avoid reused, common and pattern-based credentials. Use a password manager and MFA.",
        leakage: "Reduce exposure with access control, encryption, updates, restricted sharing and training.",
        quiz: "Use evidence and defensive principles from the rooms rather than guessing."
    };
    ARENA.hints += 1;
    arenaSaveState();
    const box = document.getElementById("arenaHintBox");
    if (box) {
        box.textContent = hints[roomId] || "Review the scenario and observable evidence.";
        box.classList.remove("hidden");
    }
}
window.arenaHint = arenaHint;
function arenaRefreshTaskPanel(roomId) {
    const panel = document.getElementById("arenaTaskPanel");
    if (!panel) return;
    const room = ARENA_ROOMS[roomId];
    const states = arenaRoomTaskState(roomId);
    const progress = arenaTaskProgress(roomId);
    panel.innerHTML = `
        <div class="row" style="justify-content:space-between">
            <b>Mission Tasks</b>
            <span class="badge">${progress.done}/${progress.total}</span>
        </div>
        <div class="arena-progress-track">
            <div class="arena-progress-fill" style="width:${progress.percent}%"></div>
        </div>
        ${room.tasks.map((task, index) => `
            <div class="arena-task ${states[index] ? "done" : ""}">
                <button
                    aria-label="Complete task"
                    onclick="arenaCompleteTask('${roomId}', ${index})"
                    title="Mark objective complete"
                >${states[index] ? "✓" : index + 1}</button>
                <span>${esc(task)}</span>
            </div>
        `).join("")}
        <button
            class="btn secondary"
            style="width:100%;margin-top:14px"
            onclick="arenaHint('${roomId}')"
        >
            Request Hint
        </button>
        <div id="arenaHintBox" class="arena-hint hidden"></div>
        <div class="arena-hint">
            <b>Room Reward:</b> +${room.xp} XP<br>
            <span class="muted">Complete all objectives to earn XP.</span>
        </div>
    `;
}
function arenaWrapCurrentRoom(roomId) {
    arenaInjectStyles();
    const room = ARENA_ROOMS[roomId];
    if (!room) return;
    const content = document.getElementById("content");
    if (!content) return;
    const fragment = document.createDocumentFragment();
    while (content.firstChild) {
        fragment.appendChild(content.firstChild);
    }
    const progress = arenaTaskProgress(roomId);
    content.innerHTML = `
        <div class="arena-topbar">
            <div class="arena-brandline">
                <span class="arena-chip">⚡ ${ARENA.xp} XP</span>
                <span class="arena-chip">🎯 ${Object.keys(ARENA.completed).filter(k => ARENA.completed[k]).length} Rooms Complete</span>
                <span class="arena-chip">💡 ${ARENA.hints} Hints Used</span>
            </div>
            <button class="btn secondary" onclick="show('dashboard')">← Training Path</button>
        </div>
        <div class="arena-room-head">
            <div class="arena-room-code">${room.code}</div>
            <div class="arena-room-title">${room.title}</div>
            <div class="arena-room-meta">
                <span class="arena-chip">Difficulty: ${room.difficulty}</span>
                <span class="arena-chip">Reward: +${room.xp} XP</span>
                <span class="arena-chip">Progress: ${progress.percent}%</span>
            </div>
            <div class="arena-scenario">
                <b>Scenario</b><br>
                ${esc(room.scenario)}
            </div>
        </div>
        <div class="arena-layout">
            <div id="arenaWorkspace" class="arena-workspace"></div>
            <aside id="arenaTaskPanel" class="arena-side"></aside>
        </div>
    `;
    document.getElementById("arenaWorkspace").appendChild(fragment);
    arenaRefreshTaskPanel(roomId);
}
function arenaRenderDashboard() {
    arenaInjectStyles();
    setTitle(
        "Cyber Training Arena",
        "Hands-on defensive cybersecurity rooms + AI/OSINT phishing investigation."
    );
    const roomIds = Object.keys(ARENA_ROOMS);
    const completed = roomIds.filter(id => ARENA.completed[id]).length;
    const total = roomIds.length;
    const pct = Math.round((completed / total) * 100);
    document.getElementById("content").innerHTML = `
        <div class="arena-dashboard-hero">
            <div class="arena-room-code">CYBERLAB AI / TRAINING PATH</div>
            <h2 style="margin:4px 0 8px">Defensive Cyber Operations Path</h2>
            <p class="muted">
                Complete mission-driven rooms, investigate evidence, solve tasks,
                earn XP and finish the final cyber challenge.
            </p>
            <div class="arena-room-meta">
                <span class="arena-chip">⚡ ${ARENA.xp} XP</span>
                <span class="arena-chip">✅ ${completed}/${total} Rooms</span>
                <span class="arena-chip">📈 ${pct}% Complete</span>
                <span class="arena-chip">🤖 AI/OSINT Ready</span>
            </div>
            <div class="arena-progress-track" style="margin-top:16px">
                <div class="arena-progress-fill" style="width:${pct}%"></div>
            </div>
        </div>
        <div class="row" style="justify-content:space-between;margin-bottom:12px">
            <h2 style="margin:0">Learning Path</h2>
            <span class="muted">Choose a room and complete its objectives.</span>
        </div>
        <div class="arena-path">
            ${roomIds.map(id => {
                const room = ARENA_ROOMS[id];
                const p = arenaTaskProgress(id);
                return `
                    <div class="arena-room-card">
                        <div class="row" style="justify-content:space-between">
                            <span class="badge">${room.code}</span>
                            <span class="arena-chip">${room.difficulty}</span>
                        </div>
                        <h3>${esc(room.title)}</h3>
                        <p class="muted">${esc(room.scenario)}</p>
                        <div class="arena-progress-track">
                            <div class="arena-progress-fill" style="width:${p.percent}%"></div>
                        </div>
                        <div class="room-footer">
                            <span>${ARENA.completed[id] ? "✅ Complete" : `${p.done}/${p.total} tasks`}</span>
                            <button class="btn" onclick="show('${id}')">
                                ${ARENA.completed[id] ? "Re-enter Room" : "Start Room →"}
                            </button>
                        </div>
                    </div>
                `;
            }).join("")}
        </div>
    `;
}
// Preserve all existing working lab renderers before replacing the
// presentation layer with the room-based experience.
const arenaLegacy = {
    phishing: renderPhishing,
    investigator: renderInvestigator,
    xss: renderXss,
    sqli: renderSqli,
    password: renderPassword,
    malware: renderMalware,
    virus: renderVirus,
    ransomware: renderRansom,
    social: renderSocial,
    weak: renderWeak,
    leakage: renderLeak,
    quiz: renderQuiz
};
function arenaRenderPhishing() {
    arenaLegacy.phishing();
    arenaWrapCurrentRoom("phishing");
    const originalJudge = window.judgeEmail;
    if (originalJudge && !originalJudge.__arenaWrapped) {
        const wrapped = (...args) => {
            const result = originalJudge(...args);
            arenaCompleteTask("phishing", 1);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.judgeEmail = wrapped;
    }
    const clueButtons = document.querySelectorAll("#arenaWorkspace button");
    clueButtons.forEach(btn => {
        if ((btn.textContent || "").includes("clue")) {
            btn.addEventListener("click", () => arenaCompleteTask("phishing", 2), { once: true });
        }
    });
    const investigatorBtn = [...document.querySelectorAll("#arenaWorkspace button")]
        .find(btn => (btn.textContent || "").includes("Phishing Investigator"));
    if (investigatorBtn) {
        investigatorBtn.addEventListener("click", () => arenaCompleteTask("phishing", 3), { once: true });
    }
    arenaCompleteTask("phishing", 0);
}
function arenaRenderInvestigator() {
    arenaLegacy.investigator();
    arenaWrapCurrentRoom("investigator");
    const form = document.getElementById("urlForm");
    if (form) {
        form.addEventListener("submit", () => {
            arenaCompleteTask("investigator", 0);
            setTimeout(() => {
                const analysis = document.getElementById("analysis");
                if (analysis && analysis.textContent.includes("DNS")) arenaCompleteTask("investigator", 1);
                if (analysis && (analysis.textContent.includes("Domain") || analysis.textContent.includes("SSL"))) arenaCompleteTask("investigator", 2);
                if (analysis && (analysis.textContent.includes("Risk Score") || analysis.textContent.includes("ML Probability"))) arenaCompleteTask("investigator", 3);
            }, 2500);
        });
    }
}
function arenaRenderXss() {
    arenaLegacy.xss();
    arenaWrapCurrentRoom("xss");
    const input = document.getElementById("xssIn");
    if (input) {
        input.addEventListener("input", () => {
            arenaCompleteTask("xss", 0);
            arenaCompleteTask("xss", 1);
            arenaCompleteTask("xss", 2);
        });
    }
    arenaCompleteTask("xss", 3);
}
function arenaRenderSqli() {
    arenaLegacy.sqli();
    arenaWrapCurrentRoom("sqli");
    arenaCompleteTask("sqli", 0);
    const original = window.mockLogin;
    if (original && !original.__arenaWrapped) {
        const wrapped = (...args) => {
            const result = original(...args);
            arenaCompleteTask("sqli", 1);
            arenaCompleteTask("sqli", 2);
            arenaCompleteTask("sqli", 3);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.mockLogin = wrapped;
    }
}
function arenaRenderPassword() {
    arenaLegacy.password();
    arenaWrapCurrentRoom("password");
    const input = document.getElementById("pw");
    if (input) {
        input.addEventListener("input", () => {
            arenaCompleteTask("password", 0);
            const out = document.getElementById("pwOut");
            const txt = out ? out.textContent : "";
            if (/Fair|Good|Strong/i.test(txt)) arenaCompleteTask("password", 1);
            if (/entropy/i.test(txt)) arenaCompleteTask("password", 2);
            if (/MFA|14\+/i.test(txt)) arenaCompleteTask("password", 3);
        });
    }
}
function arenaRenderMalware() {
    arenaLegacy.malware();
    arenaWrapCurrentRoom("malware");
    const original = window.malScan;
    if (original && !original.__arenaWrapped) {
        const wrapped = (...args) => {
            arenaCompleteTask("malware", 0);
            const result = original(...args);
            setTimeout(() => arenaCompleteTask("malware", 1), 900);
            setTimeout(() => arenaCompleteTask("malware", 2), 1700);
            setTimeout(() => arenaCompleteTask("malware", 3), 2700);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.malScan = wrapped;
    }
}
function arenaRenderVirus() {
    arenaLegacy.virus();
    arenaWrapCurrentRoom("virus");
    arenaCompleteTask("virus", 0);
    const spread = window.spreadVirus;
    if (spread && !spread.__arenaWrapped) {
        const wrapped = (...args) => {
            arenaCompleteTask("virus", 1);
            const result = spread(...args);
            setTimeout(() => arenaCompleteTask("virus", 2), 800);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.spreadVirus = wrapped;
    }
    const reset = window.resetVirus;
    if (reset && !reset.__arenaWrapped) {
        const wrapped = (...args) => {
            const result = reset(...args);
            arenaCompleteTask("virus", 3);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.resetVirus = wrapped;
    }
}
function arenaRenderRansomware() {
    arenaLegacy.ransomware();
    arenaWrapCurrentRoom("ransomware");
    const original = window.startRansom;
    if (original && !original.__arenaWrapped) {
        const wrapped = (...args) => {
            arenaCompleteTask("ransomware", 0);
            arenaCompleteTask("ransomware", 1);
            const result = original(...args);
            arenaCompleteTask("ransomware", 2);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.startRansom = wrapped;
    }
    // Closing the overlay is treated as completing the local incident.
    document.addEventListener("click", event => {
        if (event.target && event.target.closest && event.target.closest("#ransom button")) {
            setTimeout(() => arenaCompleteTask("ransomware", 3), 100);
        }
    }, { once: true });
}
function arenaRenderSocial() {
    arenaLegacy.social();
    arenaWrapCurrentRoom("social");
    arenaCompleteTask("social", 0);
    const original = window.socialAns;
    if (original && !original.__arenaWrapped) {
        const wrapped = (...args) => {
            const result = original(...args);
            arenaCompleteTask("social", 1);
            if (S.social >= 2 || S.socialScore >= 2) arenaCompleteTask("social", 2);
            arenaCompleteTask("social", 3);
            return result;
        };
        wrapped.__arenaWrapped = true;
        window.socialAns = wrapped;
    }
}
function arenaRenderWeak() {
    arenaLegacy.weak();
    arenaWrapCurrentRoom("weak");
    arenaCompleteTask("weak", 0);
    arenaCompleteTask("weak", 1);
    arenaCompleteTask("weak", 2);
    arenaCompleteTask("weak", 3);
}
function arenaRenderLeakage() {
    arenaLegacy.leakage();
    arenaWrapCurrentRoom("leakage");
    arenaCompleteTask("leakage", 0);
    const checks = document.querySelectorAll('#arenaWorkspace input[type="checkbox"]');
    checks.forEach(check => {
        check.addEventListener("change", () => {
            arenaCompleteTask("leakage", 1);
            setTimeout(() => {
                arenaCompleteTask("leakage", 2);
                const contentText = document.getElementById("arenaWorkspace")?.textContent || "";
                if (/low|reduced|good|secure/i.test(contentText)) arenaCompleteTask("leakage", 3);
            }, 100);
        });
    });
}
function arenaRenderQuiz() {
    arenaLegacy.quiz();
    arenaWrapCurrentRoom("quiz");
    const form = document.getElementById("quizForm");
    if (form) {
        arenaCompleteTask("quiz", 0);
        form.addEventListener("submit", () => {
            arenaCompleteTask("quiz", 1);
            setTimeout(() => {
                arenaCompleteTask("quiz", 2);
                if (document.body.textContent.includes("Certificate")) {
                    arenaCompleteTask("quiz", 3);
                }
            }, 200);
        });
    }
}
// Replace renderer references with the new training-room layer.
renderers.dashboard = arenaRenderDashboard;
renderers.phishing = arenaRenderPhishing;
renderers.investigator = arenaRenderInvestigator;
renderers.xss = arenaRenderXss;
renderers.sqli = arenaRenderSqli;
renderers.password = arenaRenderPassword;
renderers.malware = arenaRenderMalware;
renderers.virus = arenaRenderVirus;
renderers.ransomware = arenaRenderRansomware;
renderers.social = arenaRenderSocial;
renderers.weak = arenaRenderWeak;
renderers.leakage = arenaRenderLeakage;
renderers.quiz = arenaRenderQuiz;
// Update sidebar labels to room-oriented language without changing IDs.
views.splice(0, views.length,
    ['dashboard', '🧭 Training Path'],
    ['phishing', '📧 Room 01 · Phishing'],
    ['investigator', '🔎 Room 02 · AI / OSINT'],
    ['xss', '💻 Room 03 · XSS'],
    ['sqli', '🗄 Room 04 · SQLi'],
    ['password', '🔑 Room 05 · Credentials'],
    ['malware', '🦠 Room 06 · Malware'],
    ['virus', '🧬 Room 07 · Propagation'],
    ['ransomware', '🔒 Room 08 · Ransomware'],
    ['social', '🧠 Room 09 · Social Eng.'],
    ['weak', '🔐 Room 10 · Weak Passwords'],
    ['leakage', '💧 Room 11 · Data Exposure'],
    ['quiz', '🏁 Final Challenge']
);
arenaInjectStyles();
// ============================================================
// CYBERLAB AI - LEARN → LAB → TASKS → FLAG → XP SYSTEM
// ============================================================
//
// Adds a TryHackMe-inspired learning flow inside the existing
// script.js without creating another labs.js file.
//
// All lab scenarios are fictional/local/defensive.
// ============================================================
const LAB_ROOMS = {
    phishing: {
        learnTitle: "Phishing Investigation Fundamentals",
        learn: [
            "Phishing uses impersonation and social engineering to push a victim into an unsafe action.",
            "Always inspect the sender domain, message language, visible destination and request for sensitive data.",
            "Urgency, fear, secrecy, payment requests and credential requests are important red flags.",
            "A suspicious URL should be investigated passively instead of opened directly."
        ],
        flag: "FLAG{PHISHING_TRIAGE}",
        flagHint: "Think about the main activity performed in this room.",
        xp: 100
    },
    investigator: {
        learnTitle: "AI + OSINT Investigation",
        learn: [
            "URL investigation should combine multiple evidence sources instead of trusting one signal.",
            "Useful evidence includes URL structure, DNS, IP context, RDAP registration, TLS certificate data and threat intelligence.",
            "The ML prediction is one signal, not absolute proof.",
            "The final decision should correlate observable evidence with the model score and explain why the URL is risky or low risk."
        ],
        flag: "FLAG{OSINT_CORRELATION}",
        flagHint: "The key idea is correlating multiple OSINT signals.",
        xp: 180
    },
    xss: {
        learnTitle: "Cross-Site Scripting",
        learn: [
            "XSS happens when untrusted input is interpreted as active browser content.",
            "Reflected, stored and DOM-based XSS differ in where the untrusted content is introduced or processed.",
            "Context-aware output encoding is one of the strongest defenses.",
            "Content Security Policy and careful sanitization provide additional protection."
        ],
        flag: "FLAG{OUTPUT_ENCODING}",
        flagHint: "The flag names the main defensive technique taught in this room.",
        xp: 120
    },
    sqli: {
        learnTitle: "SQL Injection",
        learn: [
            "SQL injection becomes possible when application input is mixed directly into SQL syntax.",
            "Attack-like characters or keywords are indicators, but the core weakness is unsafe query construction.",
            "Parameterized queries keep SQL code separate from user values.",
            "Least-privileged database accounts and secure password storage reduce impact."
        ],
        flag: "FLAG{PARAMETERIZED_QUERIES}",
        flagHint: "Use the strongest SQLi prevention concept shown in the lab.",
        xp: 140
    },
    password: {
        learnTitle: "Password Security & Cracking Concepts",
        learn: [
            "Weak passwords are easier to guess because they use common words, patterns, short lengths or reuse.",
            "Dictionary attacks try likely passwords first; brute-force search explores possible combinations.",
            "Long unique passwords or passphrases generally resist guessing better than predictable substitutions.",
            "MFA reduces account risk even when a password is exposed."
        ],
        flag: "FLAG{LONG_UNIQUE_MFA}",
        flagHint: "Combine the three strongest password recommendations.",
        xp: 120
    },
    malware: {
        learnTitle: "Malware Triage",
        learn: [
            "Malware triage should begin with safe evidence collection rather than executing an unknown file.",
            "Useful static evidence includes file metadata, hashes, strings and known indicators.",
            "Containment can isolate a suspected endpoint while investigation continues.",
            "Evidence should be preserved before cleanup or recovery."
        ],
        flag: "FLAG{STATIC_TRIAGE}",
        flagHint: "This room focuses on analysis without execution.",
        xp: 140
    },
    virus: {
        learnTitle: "Propagation & Containment",
        learn: [
            "Self-propagating malware can move between reachable vulnerable systems.",
            "Isolation reduces immediate spread.",
            "Network segmentation reduces lateral movement paths.",
            "Patching and monitoring reduce future propagation risk."
        ],
        flag: "FLAG{ISOLATE_SEGMENT_PATCH}",
        flagHint: "Use the three defensive actions emphasized in this lab.",
        xp: 130
    },
    ransomware: {
        learnTitle: "Ransomware Incident Response",
        learn: [
            "Containment should happen quickly to reduce additional impact.",
            "Preserve logs and indicators before destructive cleanup.",
            "Recovery should use verified clean backups after containment.",
            "Backups, patching, access control and monitoring improve ransomware resilience."
        ],
        flag: "FLAG{CONTAIN_PRESERVE_RESTORE}",
        flagHint: "Use the correct three-stage response sequence.",
        xp: 150
    },
    social: {
        learnTitle: "Social Engineering Defense",
        learn: [
            "Social engineering exploits human trust and decision-making.",
            "Common tactics include authority, urgency, fear, reward and secrecy.",
            "Sensitive requests should be verified using an independent trusted channel.",
            "Passwords, OTPs and confidential data should never be shared because of pressure."
        ],
        flag: "FLAG{VERIFY_INDEPENDENTLY}",
        flagHint: "What is the safest response to an unexpected sensitive request?",
        xp: 110
    },
    weak: {
        learnTitle: "Weak Credential Patterns",
        learn: [
            "Predictable passwords often contain names, years, keyboard walks, repeated characters or common words.",
            "Adding one symbol to a common password does not automatically make it strong.",
            "Unique long passwords reduce reuse and guessing risk.",
            "Password managers and MFA improve account security."
        ],
        flag: "FLAG{UNIQUE_PASSWORDS}",
        flagHint: "Focus on the most important property across different accounts.",
        xp: 90
    },
    leakage: {
        learnTitle: "Data Leakage Prevention",
        learn: [
            "Data leakage occurs when sensitive information is exposed to unauthorized people or systems.",
            "Email addresses, phone numbers, identifiers and payment data may require protection.",
            "Data minimization, encryption and role-based access control reduce exposure.",
            "DLP-style checks help detect risky sharing patterns."
        ],
        flag: "FLAG{MINIMIZE_PROTECT_DATA}",
        flagHint: "Think about minimizing and protecting sensitive data.",
        xp: 120
    },
    quiz: {
        learnTitle: "Final Cyber Challenge",
        learn: [
            "Use evidence rather than guessing.",
            "Apply the defensive concepts learned across every room.",
            "Complete the final assessment after finishing the practical rooms.",
            "Your room progress and XP are stored locally in the browser."
        ],
        flag: "FLAG{CYBERLAB_COMPLETE}",
        flagHint: "Complete the learning path.",
        xp: 250
    }
};
const LAB_FLOW_KEY = "cyberlabLearnLabFlagState";
function loadLabFlowState() {
    try {
        const parsed = JSON.parse(localStorage.getItem(LAB_FLOW_KEY) || "{}");
        return {
            flags: parsed.flags || {},
            learnSeen: parsed.learnSeen || {},
            labSeen: parsed.labSeen || {}
        };
    } catch {
        return {
            flags: {},
            learnSeen: {},
            labSeen: {}
        };
    }
}
const LAB_FLOW = loadLabFlowState();
function saveLabFlowState() {
    localStorage.setItem(
        LAB_FLOW_KEY,
        JSON.stringify(LAB_FLOW)
    );
}
function normalizeFlag(value) {
    return String(value || "")
        .trim()
        .toUpperCase()
        .replace(/\s+/g, "");
}
function labFlowProgress(roomId) {
    const room = LAB_ROOMS[roomId];
    if (!room) return 0;
    let points = 0;
    if (LAB_FLOW.learnSeen[roomId]) points += 30;
    if (LAB_FLOW.labSeen[roomId]) points += 30;
    if (LAB_FLOW.flags[roomId]) points += 40;
    return points;
}
function buildLearnPanel(roomId) {
    const room = LAB_ROOMS[roomId];
    return `
        <div class="thm-learn-panel">
            <div class="thm-section-label">LEARN</div>
            <h2>${esc(room.learnTitle)}</h2>
            <p class="muted">
                Read the concepts, then move to the practical lab.
            </p>
            <div class="thm-learn-list">
                ${room.learn.map((item, index) => `
                    <div class="thm-learn-item">
                        <div class="thm-step-num">${index + 1}</div>
                        <div>
                            ${esc(item)}
                        </div>
                    </div>
                `).join("")}
            </div>
            <div class="row" style="margin-top:16px">
                <button
                    class="btn"
                    onclick="openLabTab('${roomId}')"
                >
                    Start Practical Lab →
                </button>
            </div>
        </div>
    `;
}
function buildFlagPanel(roomId) {
    const room = LAB_ROOMS[roomId];
    const solved = Boolean(LAB_FLOW.flags[roomId]);
    return `
        <div class="card thm-flag-card">
            <div class="row" style="justify-content:space-between">
                <div>
                    <div class="thm-section-label">
                        FINAL TASK
                    </div>
                    <h3 style="margin:4px 0">
                        Submit Room Flag
                    </h3>
                </div>
                <span class="badge">
                    ${solved ? "✓ Solved" : `+${room.xp} XP`}
                </span>
            </div>
            <p class="muted">
                Complete the learning and practical lab,
                then submit the correct room flag.
            </p>
            <div class="row">
                <input
                    id="flagInput-${roomId}"
                    class="input"
                    style="flex:1;min-width:240px"
                    placeholder="FLAG{...}"
                    ${solved ? "disabled" : ""}
                >
                <button
                    class="btn"
                    onclick="submitRoomFlag('${roomId}')"
                    ${solved ? "disabled" : ""}
                >
                    ${solved ? "Flag Accepted ✓" : "Check Flag"}
                </button>
                <button
                    class="btn secondary"
                    onclick="showRoomFlagHint('${roomId}')"
                >
                    Hint
                </button>
                <button
                    class="btn secondary"
                    onclick="askBackendLabCoach('${roomId}')"
                >
                    🧠 AI Coach
                </button>
            </div>
            <div
                id="labCoach-${roomId}"
                style="margin-top:10px"
            ></div>
            <div
                id="flagHint-${roomId}"
                class="clue hidden"
            ></div>
            <div
                id="flagResult-${roomId}"
                style="margin-top:10px"
            >
                ${
                    solved
                    ? `
                        <div class="clue ok">
                            <b>Room complete.</b>
                            Flag accepted and XP recorded.
                        </div>
                    `
                    : ""
                }
            </div>
        </div>
    `;
}
function legacy_mountLearnLabFlow_DISABLED(roomId) {
    const room = LAB_ROOMS[roomId];
    const workspace = document.getElementById("arenaWorkspace");
    if (!room || !workspace) return;
    const originalNodes = [...workspace.childNodes];
    const shell = document.createElement("div");
    shell.className = "thm-room-shell";
    shell.innerHTML = `
        <div class="thm-tabs">
            <button
                id="learnTabBtn-${roomId}"
                class="thm-tab active"
                onclick="openLearnTab('${roomId}')"
            >
                📘 Learn
            </button>
            <button
                id="labTabBtn-${roomId}"
                class="thm-tab"
                onclick="openLabTab('${roomId}')"
            >
                🧪 Lab
            </button>
        </div>
        <div
            id="learnPanel-${roomId}"
            class="thm-tab-panel"
        >
            ${buildLearnPanel(roomId)}
        </div>
        <div
            id="labPanel-${roomId}"
            class="thm-tab-panel hidden"
        >
            <div class="thm-section-label">
                PRACTICAL LAB
            </div>
            <div id="labOriginal-${roomId}"></div>
            ${buildFlagPanel(roomId)}
        </div>
    `;
    workspace.innerHTML = "";
    workspace.appendChild(shell);
    const holder = document.getElementById(`labOriginal-${roomId}`);
    originalNodes.forEach(node => holder.appendChild(node));
    LAB_FLOW.learnSeen[roomId] = true;
    saveLabFlowState();
    updateLabFlowHeader(roomId);
}
function updateLabFlowHeader(roomId) {
    const roomHead = document.querySelector(".arena-room-head");
    if (!roomHead) return;
    let progress = roomHead.querySelector(".thm-flow-progress");
    if (!progress) {
        progress = document.createElement("div");
        progress.className = "thm-flow-progress";
        roomHead.appendChild(progress);
    }
    const pct = labFlowProgress(roomId);
    progress.innerHTML = `
        <div class="row" style="justify-content:space-between;margin-top:14px">
            <span class="muted">
                Learn → Lab → Flag
            </span>
            <b>${pct}%</b>
        </div>
        <div class="arena-progress-track">
            <div
                class="arena-progress-fill"
                style="width:${pct}%"
            ></div>
        </div>
    `;
}
window.openLearnTab = roomId => {
    const learn = document.getElementById(`learnPanel-${roomId}`);
    const lab = document.getElementById(`labPanel-${roomId}`);
    const learnBtn = document.getElementById(`learnTabBtn-${roomId}`);
    const labBtn = document.getElementById(`labTabBtn-${roomId}`);
    if (!learn || !lab) return;
    learn.classList.remove("hidden");
    lab.classList.add("hidden");
    learnBtn?.classList.add("active");
    labBtn?.classList.remove("active");
    LAB_FLOW.learnSeen[roomId] = true;
    saveLabFlowState();
    updateLabFlowHeader(roomId);
};
window.openLabTab = roomId => {
    const learn = document.getElementById(`learnPanel-${roomId}`);
    const lab = document.getElementById(`labPanel-${roomId}`);
    const learnBtn = document.getElementById(`learnTabBtn-${roomId}`);
    const labBtn = document.getElementById(`labTabBtn-${roomId}`);
    if (!learn || !lab) return;
    learn.classList.add("hidden");
    lab.classList.remove("hidden");
    learnBtn?.classList.remove("active");
    labBtn?.classList.add("active");
    LAB_FLOW.labSeen[roomId] = true;
    saveLabFlowState();
    updateLabFlowHeader(roomId);
};
window.showRoomFlagHint = roomId => {
    const room = LAB_ROOMS[roomId];
    const box = document.getElementById(`flagHint-${roomId}`);
    if (!room || !box) return;
    box.textContent = `Hint: ${room.flagHint}`;
    box.classList.remove("hidden");
};
window.submitRoomFlag = roomId => {
    const room = LAB_ROOMS[roomId];
    const input = document.getElementById(`flagInput-${roomId}`);
    const result = document.getElementById(`flagResult-${roomId}`);
    if (!room || !input || !result) return;
    const provided = normalizeFlag(input.value);
    const expected = normalizeFlag(room.flag);
    if (!provided) {
        result.innerHTML = `
            <div class="clue warn">
                Enter a flag first.
            </div>
        `;
        return;
    }
    if (provided !== expected) {
        result.innerHTML = `
            <div class="clue bad">
                <b>Incorrect flag.</b>
                Review the Learn section, practical evidence
                and hint, then try again.
            </div>
        `;
        return;
    }
    if (!LAB_FLOW.flags[roomId]) {
        LAB_FLOW.flags[roomId] = true;
        if (typeof ARENA !== "undefined") {
            if (!ARENA.completed[roomId]) {
                ARENA.xp =
                    Number(ARENA.xp || 0)
                    + room.xp;
            }
            ARENA.completed[roomId] = true;
            if (typeof arenaSaveState === "function") {
                arenaSaveState();
            }
        }
    }
    saveLabFlowState();
    input.disabled = true;
    result.innerHTML = `
        <div class="clue ok">
            <b>Correct flag! 🎉</b>
            Room completed. +${room.xp} XP awarded.
        </div>
    `;
    toast(`Correct flag! +${room.xp} XP`);
    updateLabFlowHeader(roomId);
    if (typeof arenaRefreshTaskPanel === "function") {
        arenaRefreshTaskPanel(roomId);
    }
};
// ============================================================
// BACKEND AI LAB COACH
// ============================================================
function collectLabEvidence(roomId) {
    const evidence = {
        room: roomId,
        learn_seen: Boolean(LAB_FLOW.learnSeen[roomId]),
        lab_seen: Boolean(LAB_FLOW.labSeen[roomId]),
        room_progress: labFlowProgress(roomId)
    };
    if (typeof arenaTaskProgress === "function") {
        const progress = arenaTaskProgress(roomId);
        evidence.tasks_completed = progress.done;
        evidence.tasks_total = progress.total;
        evidence.task_progress_percent = progress.percent;
    }
    if (roomId === "phishing") {
        const email = emails[S.phishIndex];
        evidence.email_category = email?.cat;
        evidence.sender = email?.from;
        evidence.subject = email?.sub;
        evidence.has_external_link =
            Boolean(email?.link && !/^no/i.test(email.link));
    }
    if (roomId === "xss") {
        const value =
            document.getElementById("xssIn")?.value || "";
        evidence.input_length = value.length;
        evidence.contains_markup = /<[^>]+>/.test(value);
        evidence.safe_output_present =
            Boolean(document.getElementById("safe"));
    }
    if (roomId === "sqli") {
        const user =
            document.getElementById("sqlUser")?.value || "";
        const pass =
            document.getElementById("sqlPass")?.value || "";
        evidence.input_length = user.length + pass.length;
        evidence.injection_like_pattern =
            /('|\"|--|\bor\b|\bunion\b)/i.test(
                `${user} ${pass}`
            );
        evidence.defense = "parameterized queries";
    }
    if (roomId === "password") {
        const value =
            document.getElementById("pw")?.value || "";
        evidence.password_length = value.length;
        evidence.has_lowercase = /[a-z]/.test(value);
        evidence.has_uppercase = /[A-Z]/.test(value);
        evidence.has_number = /\d/.test(value);
        evidence.has_symbol = /[^A-Za-z0-9]/.test(value);
        // Never send the actual password to the backend.
    }
    if (roomId === "malware") {
        evidence.demo_terminal =
            (
                document.getElementById("term")?.textContent
                || ""
            ).slice(0, 500);
        evidence.execution_performed = false;
    }
    if (roomId === "virus") {
        evidence.infected_nodes =
            document.querySelectorAll(
                ".virus-grid .infected"
            ).length;
        evidence.total_nodes =
            document.querySelectorAll(
                ".virus-grid .cell"
            ).length;
    }
    if (roomId === "social") {
        evidence.scenario_index = S.social;
        evidence.current_score = S.socialScore;
    }
    if (roomId === "quiz") {
        evidence.quiz_score = S.quizScore;
    }
    return evidence;
}
window.askBackendLabCoach = async roomId => {
    const box =
        document.getElementById(
            `labCoach-${roomId}`
        );
    if (!box) return;
    if (roomId === "investigator") {
        box.innerHTML = `
            <div class="clue">
                This room uses the dedicated real
                <b>/api/analyze</b> OSINT + ML +
                risk-correlation pipeline above.
            </div>
        `;
        return;
    }
    box.innerHTML = `
        <div class="clue">
            🧠 Analyzing the evidence from this
            training room...
        </div>
    `;
    try {
        const response = await fetch(
            "/api/lab-coach",
            {
                method: "POST",
                headers: {
                    "Content-Type":
                        "application/json"
                },
                body: JSON.stringify({
                    module: roomId,
                    action: "review_current_lab",
                    evidence:
                        collectLabEvidence(roomId)
                })
            }
        );
        const data = await response.json();
        if (!response.ok) {
            throw new Error(
                data.detail
                || "AI Lab Coach failed"
            );
        }
        const findings =
            Array.isArray(data.findings)
            ? data.findings
            : [];
        const recommendations =
            Array.isArray(data.recommendations)
            ? data.recommendations
            : [];
        box.innerHTML = `
            <div class="card">
                <h3>
                    🧠 ${esc(
                        data.title
                        || "AI Lab Coach"
                    )}
                </h3>
                <p class="muted">
                    Evidence coverage confidence:
                    ${esc(
                        data.confidence
                        ?? "--"
                    )}%
                </p>
                <h4>Observed Evidence</h4>
                <ul>
                    ${
                        findings.length
                        ? findings
                            .map(item =>
                                `<li>${esc(item)}</li>`
                            )
                            .join("")
                        : "<li>No evidence supplied.</li>"
                    }
                </ul>
                <h4>Defensive Guidance</h4>
                <ul>
                    ${
                        recommendations.length
                        ? recommendations
                            .map(item =>
                                `<li>${esc(item)}</li>`
                            )
                            .join("")
                        : "<li>No recommendation returned.</li>"
                    }
                </ul>
                <p class="muted">
                    ${
                        esc(
                            data.confidence_meaning
                            || "Evidence-based training guidance"
                        )
                    }
                </p>
            </div>
        `;
    } catch (error) {
        box.innerHTML = `
            <div class="clue bad">
                <b>AI Coach unavailable.</b><br>
                ${esc(error.message)}
            </div>
        `;
    }
};
// ============================================================
// DYNAMIC FLAG DISCOVERY
// ============================================================
//
// The user should obtain each flag from the lesson/lab outcome
// instead of seeing it directly in the UI.
//
// ============================================================
function revealDerivedFlag(roomId, message) {
    const room = LAB_ROOMS[roomId];
    if (!room) return;
    const existing = document.getElementById(`derivedFlag-${roomId}`);
    if (existing) {
        existing.innerHTML = `
            <b>Flag discovered:</b>
            <code>${esc(room.flag)}</code>
            <div class="muted">${esc(message)}</div>
        `;
        return;
    }
    const flagCard = document.getElementById(`flagInput-${roomId}`)?.closest(".card");
    if (!flagCard) return;
    const clue = document.createElement("div");
    clue.id = `derivedFlag-${roomId}`;
    clue.className = "clue ok";
    clue.style.marginTop = "12px";
    clue.innerHTML = `
        <b>Flag discovered:</b>
        <code>${esc(room.flag)}</code>
        <div class="muted">${esc(message)}</div>
    `;
    flagCard.insertBefore(
        clue,
        flagCard.querySelector(".row:nth-of-type(2)") || null
    );
}
// ============================================================
// ROOM-SPECIFIC FLAG CONDITIONS
// ============================================================
function installRoomFlagHooks(roomId) {
    if (roomId === "phishing") {
        const original = window.judgeEmail;
        if (original && !original.__flagWrapped) {
            const wrapped = choice => {
                const current = emails[S.phishIndex];
                const ok = choice === current.phish;
                const result = original(choice);
                if (ok) {
                    revealDerivedFlag(
                        "phishing",
                        "Correctly classified the current email."
                    );
                }
                return result;
            };
            wrapped.__flagWrapped = true;
            window.judgeEmail = wrapped;
        }
    }
    if (roomId === "investigator") {
        const form = document.getElementById("urlForm");
        if (form) {
            form.addEventListener(
                "submit",
                () => {
                    const checker = setInterval(
                        () => {
                            const analysis = document.getElementById("analysis");
                            const text = analysis?.textContent || "";
                            if (
                                /Risk Score/i.test(text) &&
                                /ML Probability/i.test(text) &&
                                /Domain/i.test(text)
                            ) {
                                clearInterval(checker);
                                revealDerivedFlag(
                                    "investigator",
                                    "Completed a correlated URL investigation."
                                );
                            }
                        },
                        500
                    );
                    setTimeout(
                        () => clearInterval(checker),
                        20000
                    );
                }
            );
        }
    }
    if (roomId === "xss") {
        const input = document.getElementById("xssIn");
        if (input) {
            input.addEventListener(
                "input",
                () => {
                    if (input.value.length > 0) {
                        revealDerivedFlag(
                            "xss",
                            "Compared unsafe interpretation with escaped output."
                        );
                    }
                },
                { once: true }
            );
        }
    }
    if (roomId === "sqli") {
        const original = window.mockLogin;
        if (original && !original.__flagWrapped) {
            const wrapped = (...args) => {
                const result = original(...args);
                revealDerivedFlag(
                    "sqli",
                    "Identified injection-like input and the parameterized-query defense."
                );
                return result;
            };
            wrapped.__flagWrapped = true;
            window.mockLogin = wrapped;
        }
    }
    if (roomId === "password") {
        const input = document.getElementById("pw");
        if (input) {
            input.addEventListener(
                "input",
                () => {
                    const value = input.value || "";
                    if (
                        value.length >= 14 &&
                        /[a-z]/.test(value) &&
                        /[A-Z]/.test(value) &&
                        /\d/.test(value)
                    ) {
                        revealDerivedFlag(
                            "password",
                            "Created a stronger long training password."
                        );
                    }
                }
            );
        }
    }
    if (roomId === "malware") {
        const original = window.malScan;
        if (original && !original.__flagWrapped) {
            const wrapped = (...args) => {
                const result = original(...args);
                setTimeout(
                    () => {
                        revealDerivedFlag(
                            "malware",
                            "Completed the safe scan-and-containment workflow."
                        );
                    },
                    2600
                );
                return result;
            };
            wrapped.__flagWrapped = true;
            window.malScan = wrapped;
        }
    }
    if (roomId === "virus") {
        const original = window.spreadVirus;
        if (original && !original.__flagWrapped) {
            const wrapped = (...args) => {
                const result = original(...args);
                setTimeout(
                    () => {
                        revealDerivedFlag(
                            "virus",
                            "Observed propagation and reviewed containment controls."
                        );
                    },
                    1200
                );
                return result;
            };
            wrapped.__flagWrapped = true;
            window.spreadVirus = wrapped;
        }
    }
    if (roomId === "ransomware") {
        const original = window.startRansom;
        if (original && !original.__flagWrapped) {
            const wrapped = (...args) => {
                const result = original(...args);
                revealDerivedFlag(
                    "ransomware",
                    "Started the fictional ransomware incident-response scenario."
                );
                return result;
            };
            wrapped.__flagWrapped = true;
            window.startRansom = wrapped;
        }
    }
    if (roomId === "social") {
        const original = window.socialAns;
        if (original && !original.__flagWrapped) {
            const wrapped = correct => {
                const result = original(correct);
                if (correct) {
                    revealDerivedFlag(
                        "social",
                        "Selected the independently verified safe response."
                    );
                }
                return result;
            };
            wrapped.__flagWrapped = true;
            window.socialAns = wrapped;
        }
    }
    if (roomId === "weak") {
        revealDerivedFlag(
            "weak",
            "Review the weak-pattern guidance and stronger alternatives."
        );
    }
    if (roomId === "leakage") {
        const controls = document.querySelectorAll(
            '#arenaWorkspace input[type="checkbox"]'
        );
        controls.forEach(control => {
            control.addEventListener(
                "change",
                () => {
                    const checked = [
                        ...document.querySelectorAll(
                            '#arenaWorkspace input[type="checkbox"]:checked'
                        )
                    ].length;
                    if (checked >= 3) {
                        revealDerivedFlag(
                            "leakage",
                            "Applied several data-protection controls."
                        );
                    }
                }
            );
        });
    }
    if (roomId === "quiz") {
        const form = document.getElementById("quizForm");
        if (form) {
            form.addEventListener(
                "submit",
                () => {
                    setTimeout(
                        () => {
                            revealDerivedFlag(
                                "quiz",
                                "Submitted the final cyber assessment."
                            );
                        },
                        200
                    );
                }
            );
        }
    }
}
// ============================================================
// WRAP EXISTING RENDERERS WITH LEARN/LAB/FALG FLOW
// ============================================================
const FLOW_BASE_RENDERERS = {};
Object.keys(LAB_ROOMS).forEach(roomId => {
    FLOW_BASE_RENDERERS[roomId] = renderers[roomId];
});
Object.keys(LAB_ROOMS).forEach(roomId => {
    renderers[roomId] = () => {
        const base = FLOW_BASE_RENDERERS[roomId];
        if (typeof base === "function") {
            base();
        }
        /* legacy Learn/Lab flow disabled: v7.3 uses direct Start Lab */
        installRoomFlagHooks(roomId);
    };
});
// ============================================================
// DASHBOARD: SHOW LEARN/LAB/FLAG PROGRESS
// ============================================================
const FLOW_BASE_DASHBOARD = renderers.dashboard;
renderers.dashboard = () => {
    if (typeof FLOW_BASE_DASHBOARD === "function") {
        FLOW_BASE_DASHBOARD();
    }
    const content = document.getElementById("content");
    if (!content) return;
    const solvedCount = Object.values(LAB_FLOW.flags)
        .filter(Boolean)
        .length;
    const total = Object.keys(LAB_ROOMS).length;
    const box = document.createElement("div");
    box.className = "card thm-dashboard-summary";
    box.innerHTML = `
        <div class="row" style="justify-content:space-between">
            <div>
                <div class="thm-section-label">
                    LEARNING PROGRESS
                </div>
                <h2 style="margin:4px 0">
                    Learn → Lab → Flag → XP
                </h2>
                <p class="muted">
                    Complete every room like a hands-on cybersecurity
                    training platform.
                </p>
            </div>
            <div class="metric">
                ${solvedCount}/${total}
            </div>
        </div>
    `;
    content.prepend(box);
};
// ============================================================
// LEARN / LAB / FLAG STYLES
// ============================================================
(function injectLearnLabFlagStyles() {
    if (document.getElementById("learnLabFlagStyles")) return;
    const style = document.createElement("style");
    style.id = "learnLabFlagStyles";
    style.textContent = `
        .thm-room-shell{
            display:grid;
            gap:14px;
        }
        .thm-tabs{
            display:flex;
            gap:8px;
            padding:7px;
            background:var(--panel,#0d1928);
            border:1px solid var(--line,#243a52);
            border-radius:14px;
        }
        .thm-tab{
            flex:1;
            border:1px solid transparent;
            background:transparent;
            color:var(--muted,#95a9bd);
            padding:11px 14px;
            border-radius:10px;
            font-weight:800;
            cursor:pointer;
        }
        .thm-tab.active{
            color:var(--text,#eaf2fb);
            background:var(--panel2,#122337);
            border-color:var(--line,#243a52);
            box-shadow:inset 0 -2px 0 var(--accent,#4aa8ff);
        }
        .thm-tab-panel{
            display:grid;
            gap:16px;
        }
        .thm-learn-panel{
            border:1px solid var(--line,#243a52);
            background:var(--panel,#0d1928);
            border-radius:16px;
            padding:20px;
        }
        .thm-section-label{
            color:var(--accent,#4aa8ff);
            font-size:11px;
            font-weight:900;
            letter-spacing:.13em;
            text-transform:uppercase;
        }
        .thm-learn-list{
            display:grid;
            gap:10px;
            margin-top:16px;
        }
        .thm-learn-item{
            display:grid;
            grid-template-columns:34px 1fr;
            gap:12px;
            align-items:start;
            padding:13px;
            background:var(--panel2,#122337);
            border:1px solid var(--line,#243a52);
            border-radius:12px;
            line-height:1.55;
        }
        .thm-step-num{
            width:30px;
            height:30px;
            border-radius:50%;
            display:grid;
            place-items:center;
            background:rgba(74,168,255,.12);
            border:1px solid rgba(74,168,255,.35);
            color:var(--accent,#4aa8ff);
            font-weight:900;
        }
        .thm-flag-card{
            margin-top:16px;
            border-left:4px solid var(--ok,#38c793);
        }
        .thm-flag-card code{
            display:inline-block;
            margin:0 6px;
            padding:4px 7px;
            background:#050b12;
            border-radius:6px;
            color:#87f0b5;
        }
        .thm-flow-progress{
            margin-top:12px;
        }
        .thm-dashboard-summary{
            margin-bottom:16px;
            border-top:3px solid var(--accent,#4aa8ff);
        }
        @media(max-width:700px){
            .thm-tabs{
                flex-direction:column;
            }
            .thm-learn-item{
                grid-template-columns:30px 1fr;
            }
        }
    `;
    document.head.appendChild(style);
})();
// ============================================================
// THEME
// ============================================================
document.getElementById(
    'themeBtn'
).onclick = () => {
    document.body.classList.toggle(
        'light'
    );
    localStorage.setItem(
        'light',
        document.body.classList.contains(
            'light'
        )
        ? '1'
        : '0'
    );
};
if (
    localStorage.getItem(
        'light'
    ) === '1'
) {
    document.body.classList.add(
        'light'
    );
}
// ============================================================
// MOBILE SIDEBAR
// ============================================================
document.getElementById(
    'menuBtn'
).onclick = () => {
    document
        .querySelector(
            '.sidebar'
        )
        .classList.toggle(
            'open'
        );
};
// ============================================================
// FRONTEND BUILD: 4.2.0
// Integrated with backend main.py 4.2.0, risk correlation v3,
// AI explanation v3 and evidence-based /api/lab-coach.
//
// INITIALIZE APPLICATION
// ============================================================
nav();
show('dashboard');
// ============================================================
// CYBERLAB ARENA v5.0 — ADVANCED PRACTICAL LAB LAYER
// 10 labs/module: 3 Easy + 4 Moderate + 3 Hard
// CyberBox is an isolated educational command environment.
// Displayed 10.x target IPs are fictional training identifiers;
// this frontend never sends traffic or commands to those IPs.
// Flags are generated per local session instead of being stored
// as plaintext constants. Server-side secrecy requires the
// companion backend lab engine.
// ============================================================
const CYBERLAB_V5_LABS = {"phishing": [{"id": "phishing-01", "module": "phishing", "title": "Phishing Triage 01", "difficulty": "Easy", "xp": 100, "target": "10.67.23.39"}, {"id": "phishing-02", "module": "phishing", "title": "Phishing Triage 02", "difficulty": "Easy", "xp": 120, "target": "10.68.36.68"}, {"id": "phishing-03", "module": "phishing", "title": "Phishing Triage 03", "difficulty": "Easy", "xp": 140, "target": "10.69.49.97"}, {"id": "phishing-04", "module": "phishing", "title": "Phishing Triage 04", "difficulty": "Moderate", "xp": 200, "target": "10.70.62.126"}, {"id": "phishing-05", "module": "phishing", "title": "Phishing Triage 05", "difficulty": "Moderate", "xp": 220, "target": "10.71.75.155"}, {"id": "phishing-06", "module": "phishing", "title": "Phishing Triage 06", "difficulty": "Moderate", "xp": 240, "target": "10.72.88.184"}, {"id": "phishing-07", "module": "phishing", "title": "Phishing Triage 07", "difficulty": "Moderate", "xp": 260, "target": "10.73.101.213"}, {"id": "phishing-08", "module": "phishing", "title": "Phishing Triage 08", "difficulty": "Hard", "xp": 340, "target": "10.74.114.242"}, {"id": "phishing-09", "module": "phishing", "title": "Phishing Triage 09", "difficulty": "Hard", "xp": 360, "target": "10.75.127.31"}, {"id": "phishing-10", "module": "phishing", "title": "Phishing Triage 10", "difficulty": "Hard", "xp": 380, "target": "10.76.140.60"}], "investigator": [{"id": "investigator-01", "module": "investigator", "title": "AI / OSINT Investigation 01", "difficulty": "Easy", "xp": 100, "target": "10.95.23.39"}, {"id": "investigator-02", "module": "investigator", "title": "AI / OSINT Investigation 02", "difficulty": "Easy", "xp": 120, "target": "10.96.36.68"}, {"id": "investigator-03", "module": "investigator", "title": "AI / OSINT Investigation 03", "difficulty": "Easy", "xp": 140, "target": "10.97.49.97"}, {"id": "investigator-04", "module": "investigator", "title": "AI / OSINT Investigation 04", "difficulty": "Moderate", "xp": 200, "target": "10.98.62.126"}, {"id": "investigator-05", "module": "investigator", "title": "AI / OSINT Investigation 05", "difficulty": "Moderate", "xp": 220, "target": "10.99.75.155"}, {"id": "investigator-06", "module": "investigator", "title": "AI / OSINT Investigation 06", "difficulty": "Moderate", "xp": 240, "target": "10.100.88.184"}, {"id": "investigator-07", "module": "investigator", "title": "AI / OSINT Investigation 07", "difficulty": "Moderate", "xp": 260, "target": "10.101.101.213"}, {"id": "investigator-08", "module": "investigator", "title": "AI / OSINT Investigation 08", "difficulty": "Hard", "xp": 340, "target": "10.102.114.242"}, {"id": "investigator-09", "module": "investigator", "title": "AI / OSINT Investigation 09", "difficulty": "Hard", "xp": 360, "target": "10.103.127.31"}, {"id": "investigator-10", "module": "investigator", "title": "AI / OSINT Investigation 10", "difficulty": "Hard", "xp": 380, "target": "10.104.140.60"}], "xss": [{"id": "xss-01", "module": "xss", "title": "XSS Defense 01", "difficulty": "Easy", "xp": 100, "target": "10.32.23.39"}, {"id": "xss-02", "module": "xss", "title": "XSS Defense 02", "difficulty": "Easy", "xp": 120, "target": "10.33.36.68"}, {"id": "xss-03", "module": "xss", "title": "XSS Defense 03", "difficulty": "Easy", "xp": 140, "target": "10.34.49.97"}, {"id": "xss-04", "module": "xss", "title": "XSS Defense 04", "difficulty": "Moderate", "xp": 200, "target": "10.35.62.126"}, {"id": "xss-05", "module": "xss", "title": "XSS Defense 05", "difficulty": "Moderate", "xp": 220, "target": "10.36.75.155"}, {"id": "xss-06", "module": "xss", "title": "XSS Defense 06", "difficulty": "Moderate", "xp": 240, "target": "10.37.88.184"}, {"id": "xss-07", "module": "xss", "title": "XSS Defense 07", "difficulty": "Moderate", "xp": 260, "target": "10.38.101.213"}, {"id": "xss-08", "module": "xss", "title": "XSS Defense 08", "difficulty": "Hard", "xp": 340, "target": "10.39.114.242"}, {"id": "xss-09", "module": "xss", "title": "XSS Defense 09", "difficulty": "Hard", "xp": 360, "target": "10.40.127.31"}, {"id": "xss-10", "module": "xss", "title": "XSS Defense 10", "difficulty": "Hard", "xp": 380, "target": "10.41.140.60"}], "sqli": [{"id": "sqli-01", "module": "sqli", "title": "SQL Injection Defense 01", "difficulty": "Easy", "xp": 100, "target": "10.39.23.39"}, {"id": "sqli-02", "module": "sqli", "title": "SQL Injection Defense 02", "difficulty": "Easy", "xp": 120, "target": "10.40.36.68"}, {"id": "sqli-03", "module": "sqli", "title": "SQL Injection Defense 03", "difficulty": "Easy", "xp": 140, "target": "10.41.49.97"}, {"id": "sqli-04", "module": "sqli", "title": "SQL Injection Defense 04", "difficulty": "Moderate", "xp": 200, "target": "10.42.62.126"}, {"id": "sqli-05", "module": "sqli", "title": "SQL Injection Defense 05", "difficulty": "Moderate", "xp": 220, "target": "10.43.75.155"}, {"id": "sqli-06", "module": "sqli", "title": "SQL Injection Defense 06", "difficulty": "Moderate", "xp": 240, "target": "10.44.88.184"}, {"id": "sqli-07", "module": "sqli", "title": "SQL Injection Defense 07", "difficulty": "Moderate", "xp": 260, "target": "10.45.101.213"}, {"id": "sqli-08", "module": "sqli", "title": "SQL Injection Defense 08", "difficulty": "Hard", "xp": 340, "target": "10.46.114.242"}, {"id": "sqli-09", "module": "sqli", "title": "SQL Injection Defense 09", "difficulty": "Hard", "xp": 360, "target": "10.47.127.31"}, {"id": "sqli-10", "module": "sqli", "title": "SQL Injection Defense 10", "difficulty": "Hard", "xp": 380, "target": "10.48.140.60"}], "password": [{"id": "password-01", "module": "password", "title": "Password Security 01", "difficulty": "Easy", "xp": 100, "target": "10.67.23.39"}, {"id": "password-02", "module": "password", "title": "Password Security 02", "difficulty": "Easy", "xp": 120, "target": "10.68.36.68"}, {"id": "password-03", "module": "password", "title": "Password Security 03", "difficulty": "Easy", "xp": 140, "target": "10.69.49.97"}, {"id": "password-04", "module": "password", "title": "Password Security 04", "difficulty": "Moderate", "xp": 200, "target": "10.70.62.126"}, {"id": "password-05", "module": "password", "title": "Password Security 05", "difficulty": "Moderate", "xp": 220, "target": "10.71.75.155"}, {"id": "password-06", "module": "password", "title": "Password Security 06", "difficulty": "Moderate", "xp": 240, "target": "10.72.88.184"}, {"id": "password-07", "module": "password", "title": "Password Security 07", "difficulty": "Moderate", "xp": 260, "target": "10.73.101.213"}, {"id": "password-08", "module": "password", "title": "Password Security 08", "difficulty": "Hard", "xp": 340, "target": "10.74.114.242"}, {"id": "password-09", "module": "password", "title": "Password Security 09", "difficulty": "Hard", "xp": 360, "target": "10.75.127.31"}, {"id": "password-10", "module": "password", "title": "Password Security 10", "difficulty": "Hard", "xp": 380, "target": "10.76.140.60"}], "malware": [{"id": "malware-01", "module": "malware", "title": "Malware Triage 01", "difficulty": "Easy", "xp": 100, "target": "10.60.23.39"}, {"id": "malware-02", "module": "malware", "title": "Malware Triage 02", "difficulty": "Easy", "xp": 120, "target": "10.61.36.68"}, {"id": "malware-03", "module": "malware", "title": "Malware Triage 03", "difficulty": "Easy", "xp": 140, "target": "10.62.49.97"}, {"id": "malware-04", "module": "malware", "title": "Malware Triage 04", "difficulty": "Moderate", "xp": 200, "target": "10.63.62.126"}, {"id": "malware-05", "module": "malware", "title": "Malware Triage 05", "difficulty": "Moderate", "xp": 220, "target": "10.64.75.155"}, {"id": "malware-06", "module": "malware", "title": "Malware Triage 06", "difficulty": "Moderate", "xp": 240, "target": "10.65.88.184"}, {"id": "malware-07", "module": "malware", "title": "Malware Triage 07", "difficulty": "Moderate", "xp": 260, "target": "10.66.101.213"}, {"id": "malware-08", "module": "malware", "title": "Malware Triage 08", "difficulty": "Hard", "xp": 340, "target": "10.67.114.242"}, {"id": "malware-09", "module": "malware", "title": "Malware Triage 09", "difficulty": "Hard", "xp": 360, "target": "10.68.127.31"}, {"id": "malware-10", "module": "malware", "title": "Malware Triage 10", "difficulty": "Hard", "xp": 380, "target": "10.69.140.60"}], "virus": [{"id": "virus-01", "module": "virus", "title": "Propagation & Containment 01", "difficulty": "Easy", "xp": 100, "target": "10.46.23.39"}, {"id": "virus-02", "module": "virus", "title": "Propagation & Containment 02", "difficulty": "Easy", "xp": 120, "target": "10.47.36.68"}, {"id": "virus-03", "module": "virus", "title": "Propagation & Containment 03", "difficulty": "Easy", "xp": 140, "target": "10.48.49.97"}, {"id": "virus-04", "module": "virus", "title": "Propagation & Containment 04", "difficulty": "Moderate", "xp": 200, "target": "10.49.62.126"}, {"id": "virus-05", "module": "virus", "title": "Propagation & Containment 05", "difficulty": "Moderate", "xp": 220, "target": "10.50.75.155"}, {"id": "virus-06", "module": "virus", "title": "Propagation & Containment 06", "difficulty": "Moderate", "xp": 240, "target": "10.51.88.184"}, {"id": "virus-07", "module": "virus", "title": "Propagation & Containment 07", "difficulty": "Moderate", "xp": 260, "target": "10.52.101.213"}, {"id": "virus-08", "module": "virus", "title": "Propagation & Containment 08", "difficulty": "Hard", "xp": 340, "target": "10.53.114.242"}, {"id": "virus-09", "module": "virus", "title": "Propagation & Containment 09", "difficulty": "Hard", "xp": 360, "target": "10.54.127.31"}, {"id": "virus-10", "module": "virus", "title": "Propagation & Containment 10", "difficulty": "Hard", "xp": 380, "target": "10.55.140.60"}], "ransomware": [{"id": "ransomware-01", "module": "ransomware", "title": "Ransomware Response 01", "difficulty": "Easy", "xp": 100, "target": "10.81.23.39"}, {"id": "ransomware-02", "module": "ransomware", "title": "Ransomware Response 02", "difficulty": "Easy", "xp": 120, "target": "10.82.36.68"}, {"id": "ransomware-03", "module": "ransomware", "title": "Ransomware Response 03", "difficulty": "Easy", "xp": 140, "target": "10.83.49.97"}, {"id": "ransomware-04", "module": "ransomware", "title": "Ransomware Response 04", "difficulty": "Moderate", "xp": 200, "target": "10.84.62.126"}, {"id": "ransomware-05", "module": "ransomware", "title": "Ransomware Response 05", "difficulty": "Moderate", "xp": 220, "target": "10.85.75.155"}, {"id": "ransomware-06", "module": "ransomware", "title": "Ransomware Response 06", "difficulty": "Moderate", "xp": 240, "target": "10.86.88.184"}, {"id": "ransomware-07", "module": "ransomware", "title": "Ransomware Response 07", "difficulty": "Moderate", "xp": 260, "target": "10.87.101.213"}, {"id": "ransomware-08", "module": "ransomware", "title": "Ransomware Response 08", "difficulty": "Hard", "xp": 340, "target": "10.88.114.242"}, {"id": "ransomware-09", "module": "ransomware", "title": "Ransomware Response 09", "difficulty": "Hard", "xp": 360, "target": "10.89.127.31"}, {"id": "ransomware-10", "module": "ransomware", "title": "Ransomware Response 10", "difficulty": "Hard", "xp": 380, "target": "10.90.140.60"}], "social": [{"id": "social-01", "module": "social", "title": "Social Engineering 01", "difficulty": "Easy", "xp": 100, "target": "10.53.23.39"}, {"id": "social-02", "module": "social", "title": "Social Engineering 02", "difficulty": "Easy", "xp": 120, "target": "10.54.36.68"}, {"id": "social-03", "module": "social", "title": "Social Engineering 03", "difficulty": "Easy", "xp": 140, "target": "10.55.49.97"}, {"id": "social-04", "module": "social", "title": "Social Engineering 04", "difficulty": "Moderate", "xp": 200, "target": "10.56.62.126"}, {"id": "social-05", "module": "social", "title": "Social Engineering 05", "difficulty": "Moderate", "xp": 220, "target": "10.57.75.155"}, {"id": "social-06", "module": "social", "title": "Social Engineering 06", "difficulty": "Moderate", "xp": 240, "target": "10.58.88.184"}, {"id": "social-07", "module": "social", "title": "Social Engineering 07", "difficulty": "Moderate", "xp": 260, "target": "10.59.101.213"}, {"id": "social-08", "module": "social", "title": "Social Engineering 08", "difficulty": "Hard", "xp": 340, "target": "10.60.114.242"}, {"id": "social-09", "module": "social", "title": "Social Engineering 09", "difficulty": "Hard", "xp": 360, "target": "10.61.127.31"}, {"id": "social-10", "module": "social", "title": "Social Engineering 10", "difficulty": "Hard", "xp": 380, "target": "10.62.140.60"}], "weak": [{"id": "weak-01", "module": "weak", "title": "Weak Credential Defense 01", "difficulty": "Easy", "xp": 100, "target": "10.39.23.39"}, {"id": "weak-02", "module": "weak", "title": "Weak Credential Defense 02", "difficulty": "Easy", "xp": 120, "target": "10.40.36.68"}, {"id": "weak-03", "module": "weak", "title": "Weak Credential Defense 03", "difficulty": "Easy", "xp": 140, "target": "10.41.49.97"}, {"id": "weak-04", "module": "weak", "title": "Weak Credential Defense 04", "difficulty": "Moderate", "xp": 200, "target": "10.42.62.126"}, {"id": "weak-05", "module": "weak", "title": "Weak Credential Defense 05", "difficulty": "Moderate", "xp": 220, "target": "10.43.75.155"}, {"id": "weak-06", "module": "weak", "title": "Weak Credential Defense 06", "difficulty": "Moderate", "xp": 240, "target": "10.44.88.184"}, {"id": "weak-07", "module": "weak", "title": "Weak Credential Defense 07", "difficulty": "Moderate", "xp": 260, "target": "10.45.101.213"}, {"id": "weak-08", "module": "weak", "title": "Weak Credential Defense 08", "difficulty": "Hard", "xp": 340, "target": "10.46.114.242"}, {"id": "weak-09", "module": "weak", "title": "Weak Credential Defense 09", "difficulty": "Hard", "xp": 360, "target": "10.47.127.31"}, {"id": "weak-10", "module": "weak", "title": "Weak Credential Defense 10", "difficulty": "Hard", "xp": 380, "target": "10.48.140.60"}], "leakage": [{"id": "leakage-01", "module": "leakage", "title": "Data Exposure Control 01", "difficulty": "Easy", "xp": 100, "target": "10.60.23.39"}, {"id": "leakage-02", "module": "leakage", "title": "Data Exposure Control 02", "difficulty": "Easy", "xp": 120, "target": "10.61.36.68"}, {"id": "leakage-03", "module": "leakage", "title": "Data Exposure Control 03", "difficulty": "Easy", "xp": 140, "target": "10.62.49.97"}, {"id": "leakage-04", "module": "leakage", "title": "Data Exposure Control 04", "difficulty": "Moderate", "xp": 200, "target": "10.63.62.126"}, {"id": "leakage-05", "module": "leakage", "title": "Data Exposure Control 05", "difficulty": "Moderate", "xp": 220, "target": "10.64.75.155"}, {"id": "leakage-06", "module": "leakage", "title": "Data Exposure Control 06", "difficulty": "Moderate", "xp": 240, "target": "10.65.88.184"}, {"id": "leakage-07", "module": "leakage", "title": "Data Exposure Control 07", "difficulty": "Moderate", "xp": 260, "target": "10.66.101.213"}, {"id": "leakage-08", "module": "leakage", "title": "Data Exposure Control 08", "difficulty": "Hard", "xp": 340, "target": "10.67.114.242"}, {"id": "leakage-09", "module": "leakage", "title": "Data Exposure Control 09", "difficulty": "Hard", "xp": 360, "target": "10.68.127.31"}, {"id": "leakage-10", "module": "leakage", "title": "Data Exposure Control 10", "difficulty": "Hard", "xp": 380, "target": "10.69.140.60"}]};
const CYBERLAB_V6_META = {
    phishing:{title:"Phishing Triage",icon:"📧"}, investigator:{title:"AI / OSINT Investigation",icon:"🔎"},
    xss:{title:"XSS Defense",icon:"💻"}, sqli:{title:"SQL Injection Defense",icon:"🗄"},
    password:{title:"Password Security",icon:"🔑"}, malware:{title:"Malware Triage",icon:"🦠"},
    virus:{title:"Propagation & Containment",icon:"🧬"}, ransomware:{title:"Ransomware Response",icon:"🔒"},
    social:{title:"Social Engineering",icon:"🧠"}, weak:{title:"Weak Credential Defense",icon:"🔐"},
    leakage:{title:"Data Exposure Control",icon:"💧"}
};
const CYBERLAB_V6_KEY="cyberlabArenaV6";
const CYBERLAB_V6=(()=>{try{return JSON.parse(localStorage.getItem(CYBERLAB_V6_KEY)||'{"completed":{},"sessions":{},"hints":{},"attempts":{},"xp":0}')}catch{return {completed:{},sessions:{},hints:{},attempts:{},xp:0}}})();
function cv6Save(){localStorage.setItem(CYBERLAB_V6_KEY,JSON.stringify(CYBERLAB_V6));}
function cv6Find(id){for(const list of Object.values(CYBERLAB_V5_LABS)){const x=list.find(v=>v.id===id);if(x)return x;}return null;}
function cv6Unlocked(lab){const list=CYBERLAB_V5_LABS[lab.module]||[],i=list.findIndex(x=>x.id===lab.id);return i<=0||Boolean(CYBERLAB_V6.completed[list[i-1].id]);}
function cv6Token(n=8){const a=new Uint8Array(n);crypto.getRandomValues(a);return [...a].map(x=>x.toString(16).padStart(2,'0')).join('').toUpperCase();}
function cv6Evidence(lab){
 const m={
 phishing:["reply-to-mismatch","lookalike-domain","credential-request"],investigator:["young-domain","tls-anomaly","reputation-signal"],
 xss:["unsafe-output-context","missing-encoding","dom-sink"],sqli:["unsafe-concatenation","tainted-input","parameterization-gap"],
 password:["weak-pattern","low-entropy","password-reuse"],malware:["suspicious-hash","persistence-string","network-ioc"],
 virus:["patient-zero","lateral-spread","missing-segmentation"],ransomware:["encryption-event","ransom-note","backup-impact"],
 social:["urgency-pressure","authority-abuse","verification-bypass"],weak:["default-credential","password-spray","missing-mfa"],
 leakage:["sensitive-data","public-sharing","access-control-gap"]};return m[lab.module]||["indicator-a","indicator-b","indicator-c"];
}
function cv6Vfs(lab,s){
 const ev=cv6Evidence(lab), host=`ws-${String((parseInt(lab.id.slice(-2))||1)+6).padStart(2,'0')}`;
 const moduleLog={
 phishing:`MAIL_RECEIVED\\nFrom: security@accounts-example.test\\nReply-To: verify@account-example.test\\nSubject: URGENT Account Verification\\nURL: https://account-example.test/login`,
 investigator:`URL_CASE\\nHost: account-example.test\\nDNS: ${s.target_ip}\\nTLS: certificate metadata requires review\\nRDAP: registration profile requires correlation`,
 xss:`WEB_EVENT\\nroute=/search\\nsource=query.q\\nsink=html-output\\nencoding=not-observed`,
 sqli:`APP_EVENT\\nendpoint=/login\\nquery_mode=concatenated-demo\\nparameterized=false\\nresult=blocked-training-event`,
 password:`AUTH_AUDIT\\naccount=demo-user\\npattern=reused-password\\nmfa=disabled\\npolicy=review-required`,
 malware:`EDR_ALERT\\nhost=${host}\\nfile=invoice_viewer.bin\\nsha256=${cv6Token(16).toLowerCase()}\\npersistence=training-artifact`,
 virus:`NETWORK_EVENT\\npatient_zero=${host}\\nsegment=training-lan\\nspread=simulated\\nisolation=pending`,
 ransomware:`IR_ALERT\\nhost=${host}\\nfile_changes=simulated-encryption\\nnote=README_RESTORE.txt\\nbackup=verify`,
 social:`HUMAN_RISK_EVENT\\nchannel=email+phone\\npressure=urgent\\nauthority=claimed-manager\\nverification=not-performed`,
 weak:`AUTH_EVENT\\nsource=training-gateway\\npattern=password-spray-simulation\\nmfa=missing\\nlockout=review`,
 leakage:`DLP_ALERT\\nasset=customer_sample.csv\\nclassification=confidential\\nshare=public-link\\nowner=training-user`};
 return {
  "/home/analyst/briefing.txt":`${lab.title}\\nDifficulty: ${lab.difficulty}\\nMission: investigate the fictional case, collect evidence, correlate indicators and recover the final artifact.`,
  "/home/analyst/target.txt":`Target: ${s.target_ip}\\nHost: ${host}\\nScope: isolated fictional CyberLab environment`,
  "/cases/case.log":moduleLog[lab.module]||"Training case event",
  "/logs/system.log":`[09:41] case opened\\n[09:44] suspicious event observed\\n[09:48] evidence collection requested\\n[09:52] analyst session ${s.session_id} active`,
  "/evidence/indicators.txt":ev.map((x,i)=>`EV-${String(i+1).padStart(3,'0')} ${x}`).join("\\n"),
  "/reports/README.txt":"Final report is locked until evidence has been correlated."
 };
}
function cv6Session(lab){
 const s={session_id:`CASE-${cv6Token(4)}`,target_ip:lab.target,pwd:"/home/analyst",history:[],historyIndex:0,found:[],submitted:[],tasks:{briefing:false,target:false,investigation:false,evidence:false,artifact:false},artifact:`case_${cv6Token(3).toLowerCase()}.flag`,flag:`FLAG{${lab.module.toUpperCase()}_${cv6Token(6)}}`,started:Date.now()};
 s.vfs=cv6Vfs(lab,s);CYBERLAB_V6.sessions[lab.id]=s;cv6Save();return s;
}
function cv6Dirs(s,path){const prefix=path==='/'?'/':path.replace(/\/$/,'')+'/';const out=new Set();Object.keys(s.vfs).forEach(f=>{if(f.startsWith(prefix)){const r=f.slice(prefix.length);if(r)out.add(r.split('/')[0]+(r.includes('/')?'/':''));}});return [...out].sort();}
function cv6Norm(s,p){if(!p||p==='~')return '/home/analyst';if(p.startsWith('/'))return p.replace(/\/$/,'')||'/';const parts=(s.pwd+'/'+p).split('/'),o=[];for(const x of parts){if(!x||x==='.')continue;if(x==='..')o.pop();else o.push(x);}return '/'+o.join('/');}
function cv6IsDir(s,p){p=p==='/'?'/':p.replace(/\/$/,'');return Object.keys(s.vfs).some(f=>f.startsWith(p==='/'?'/':p+'/'));}
function cv6Discover(lab,s,tag){if(!s.found.includes(tag))s.found.push(tag);const req=cv6Evidence(lab);s.tasks.investigation=req.every(x=>s.found.includes(x));}
function cv6Prompt(s){return `analyst@cyberbox:${s.pwd.replace('/home/analyst','~')||'/'}$`;}
function cv6Help(lab){return `CyberBox v6 — isolated analyst shell\n\nFilesystem:  pwd  ls [-la]  cd <dir>  cat <file>  head <file>  grep <text> <file>  find [path]\nInvestigation: status  inspect  logs  mail-header  url-info  dns  rdap  tls  ip-info  reputation\nForensics: hash  strings  processes  connections  timeline  ioc\nCasework: case  evidence  submit-evidence <indicator>  report  hint  clear\n\nAll commands operate only on generated CyberLab data. No host shell or external target access.`;}
function cv6Run(lab,s,line){
 const raw=line.trim();if(!raw)return "";const [cmd0,...args]=raw.split(/\s+/),cmd=cmd0.toLowerCase();
 if(cmd==='help')return cv6Help(lab);if(cmd==='clear')return '__CLEAR__';if(cmd==='pwd')return s.pwd;
 if(cmd==='ls'){const p=cv6Norm(s,args.find(x=>!x.startsWith('-'))||s.pwd),items=cv6Dirs(s,p);return items.length?items.join('    '):'No files found.';}
 if(cmd==='cd'){const p=cv6Norm(s,args[0]||'~');if(!cv6IsDir(s,p)&&p!=='/')return `cd: ${args[0]||''}: No such directory`;s.pwd=p;return '';}
 if(cmd==='cat'||cmd==='head'){const p=cv6Norm(s,args[0]||'');let v=s.vfs[p];if(p===`/reports/${s.artifact}`&&s.tasks.artifact)v=`FINAL EVIDENCE\\nCase correlation complete.\\nFlag: ${s.flag}`;if(v==null)return `cat: ${args[0]||''}: No such file`;if(p.endsWith('briefing.txt'))s.tasks.briefing=true;if(p.endsWith('target.txt'))s.tasks.target=true;return cmd==='head'?v.split('\\n').slice(0,5).join('\\n'):v;}
 if(cmd==='find'){return Object.keys(s.vfs).concat(s.tasks.artifact?[`/reports/${s.artifact}`]:[]).join('\\n');}
 if(cmd==='grep'){if(args.length<2)return 'usage: grep <text> <file>';const p=cv6Norm(s,args[args.length-1]),q=args.slice(0,-1).join(' ').toLowerCase(),v=s.vfs[p];if(v==null)return `grep: ${p}: No such file`;return v.split('\\n').filter(x=>x.toLowerCase().includes(q)).join('\\n')||'(no matches)';}
 if(cmd==='status')return `Session: ${s.session_id}\nTarget: ${s.target_ip}\nDifficulty: ${lab.difficulty}\nEvidence: ${s.found.length}/${cv6Evidence(lab).length}\nSubmitted: ${s.submitted.length}\nProgress: ${Math.round(Object.values(s.tasks).filter(Boolean).length/5*100)}%`;
 if(cmd==='case'||cmd==='inspect'){s.tasks.target=true;return s.vfs['/cases/case.log'];}
 if(cmd==='logs')return s.vfs['/logs/system.log'];
 const ev=cv6Evidence(lab);
 const analyst={
  'mail-header':lab.module==='phishing'?`From: security@accounts-example.test\nReply-To: verify@account-example.test\nAuthentication: review required\n[+] ${ev[0]}`:'No mail artifact is assigned to this case.',
  'url-info':`URL lexical review complete\nHost context correlated\n[+] ${ev[0]}`,
  'dns':`A ${s.target_ip}\nResolver: CyberLab virtual DNS\n[+] ${ev[Math.min(1,ev.length-1)]}`,
  'rdap':`RDAP training record: registration profile requires review\n[+] ${ev[Math.min(1,ev.length-1)]}`,
  'tls':`TLS training metadata reviewed\n[+] ${ev[Math.min(2,ev.length-1)]}`,
  'ip-info':`IP ${s.target_ip}\nScope: fictional private training identifier`,
  'reputation':`Reputation: simulated case evidence only\n[+] ${ev[Math.min(2,ev.length-1)]}`,
  'hash':`SHA-256: ${cv6Token(16).toLowerCase()} (virtual artifact)\n[+] ${ev[0]}`,
  'strings':`training_artifact\npersistence_marker\nnetwork_indicator\n[+] ${ev[Math.min(1,ev.length-1)]}`,
  'processes':`PID 412 analyst-agent\nPID 733 training-artifact [virtual]`,
  'connections':`10.0.0.7 -> ${s.target_ip}:443 [SIMULATED]`,
  'timeline':`09:41 case opened\n09:44 initial event\n09:48 suspicious indicator\n09:52 analyst investigation`,
  'ioc':ev.map((x,i)=>`EV-${i+1}: ${x}`).join('\\n')
 };
 if(Object.hasOwn(analyst,cmd)){const text=analyst[cmd];ev.forEach(x=>{if(text.includes(x))cv6Discover(lab,s,x)});return text;}
 if(cmd==='evidence')return `Discovered evidence (${s.found.length}/${ev.length})\n${s.found.length?s.found.map(x=>`[+] ${x}`).join('\\n'):'No evidence collected yet.'}\n\nRequired indicators are available in the virtual case; use analyst commands to discover them.`;
 if(cmd==='submit-evidence'){const tag=args.join('-').toLowerCase();if(!tag)return 'usage: submit-evidence <indicator>';if(!s.found.includes(tag))return `Rejected: ${tag} has not been discovered.`;if(!s.submitted.includes(tag))s.submitted.push(tag);s.tasks.evidence=s.submitted.length>=Math.min(lab.difficulty==='Easy'?2:3,ev.length);if(s.tasks.evidence&&s.tasks.investigation){s.tasks.artifact=true;s.vfs['/reports/README.txt']=`Correlation accepted. Final artifact unlocked: ${s.artifact}`;}return `Evidence accepted: ${tag}\nSubmitted: ${s.submitted.length}/${lab.difficulty==='Easy'?2:3}`;}
 if(cmd==='report'){return s.tasks.artifact?`CASE REPORT READY\nVerdict: suspicious training incident\nEvidence: ${s.submitted.join(', ')}\nFinal artifact: /reports/${s.artifact}`:'Report locked. Discover and submit sufficient evidence first.';}
 if(cmd==='hint'){CYBERLAB_V6.hints[lab.id]=Number(CYBERLAB_V6.hints[lab.id]||0)+1;cv6Save();return lab.difficulty==='Hard'?'Correlate multiple artifacts. Review case logs, specialist analyst commands, and submit only evidence you actually discovered.':lab.difficulty==='Moderate'?'Inspect the case, use module-relevant analyst commands, then submit discovered indicators.':'Start with: cat briefing.txt → cat target.txt → inspect → evidence. Use help for analyst commands.';}
 return `${cmd}: command not found. Type help.`;
}
function cv6Tasks(id){const s=CYBERLAB_V6.sessions[id],box=document.getElementById(`cv6-tasks-${id}`);if(!s||!box)return;const rows=[["briefing","Read mission briefing"],["target","Inspect target/case context"],["investigation","Discover required evidence"],["evidence","Submit validated indicators"],["artifact","Unlock final report artifact"]];box.innerHTML=rows.map(([k,v],i)=>`<div class="cv6-task ${s.tasks[k]?'done':''}"><b>${s.tasks[k]?'✓':i+1}</b><span>${esc(v)}</span></div>`).join('');const bar=document.getElementById(`cv6-progress-${id}`);if(bar)bar.style.width=`${Math.round(Object.values(s.tasks).filter(Boolean).length/5*100)}%`;const ec=document.getElementById(`cv6-evidence-${id}`);if(ec)ec.textContent=`${s.found.length}/${cv6Evidence(cv6Find(id)).length}`;}
function cv6Append(id,prompt,out){const term=document.getElementById(`cv6-term-${id}`);if(!term)return;if(out==='__CLEAR__'){term.innerHTML='';return;}const block=document.createElement('div');block.className='cv6-line';const p=document.createElement('div');p.className='cv6-prompt-line';p.textContent=`${prompt} `;const c=document.createElement('span');c.className='cv6-command';c.textContent=arguments.length>3?arguments[3]:'';p.appendChild(c);block.appendChild(p);if(out){const o=document.createElement('pre');o.className='cv6-output';o.textContent=out;block.appendChild(o);}term.appendChild(block);term.scrollTop=term.scrollHeight;}
window.cv6Command=id=>{const lab=cv6Find(id),s=CYBERLAB_V6.sessions[id],input=document.getElementById(`cv6-cmd-${id}`);if(!lab||!s||!input)return;const line=input.value.trim();if(!line)return;input.value='';const prompt=cv6Prompt(s),out=cv6Run(lab,s,line);s.history.push(line);s.history=s.history.slice(-60);s.historyIndex=s.history.length;cv6Save();cv6Append(id,prompt,out,line);cv6Tasks(id);};
window.cv6Submit=id=>{const lab=cv6Find(id),s=CYBERLAB_V6.sessions[id],input=document.getElementById(`cv6-flag-${id}`);if(!lab||!s||!input)return;CYBERLAB_V6.attempts[id]=Number(CYBERLAB_V6.attempts[id]||0)+1;if(!s.tasks.artifact||input.value.trim()!==s.flag){cv6Save();toast('Flag rejected: complete the investigation and verify the artifact.');return;}if(!CYBERLAB_V6.completed[id]){const hints=Number(CYBERLAB_V6.hints[id]||0);CYBERLAB_V6.xp+=Math.max(10,lab.xp-Math.min(Math.floor(lab.xp*.5),hints*10));}CYBERLAB_V6.completed[id]=true;cv6Save();toast('Flag accepted! Case closed and XP awarded.');cv6RenderModule(lab.module);};
window.cv6Launch = id => {
    // Compatibility redirect only. New UI uses Start Lab and v7OpenLab.
    return v7OpenLab(id);
};
// ============================================================
// LEGACY v6 ROOM UI DISABLED
// All module navigation is now routed to the backend-authoritative
// v7 learning curriculum. The old generic "Start Lab" room grid
// must never render.
// ============================================================
window.cv6RenderModule = moduleId => v7RenderModule(moduleId);
if (typeof renderers !== 'undefined') {
    Object.keys(CYBERLAB_V5_LABS).forEach(moduleId => {
        renderers[moduleId] = () => v7RenderModule(moduleId);
    });
}
(function(){if(document.getElementById('cv6-style'))return;const st=document.createElement('style');st.id='cv6-style';st.textContent=`
.cv6-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;margin-top:16px}.cv6-card{min-height:180px}.cv6-card.locked{opacity:.5}.cv6-card.done{outline:1px solid rgba(70,200,120,.5)}.cv6-module-head{display:flex;justify-content:space-between;align-items:center;gap:20px}.cv6-entry{margin-top:18px}.cv6-topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px}.cv6-topbar>div{display:flex;align-items:center;gap:10px}.cv6-live{font:700 12px ui-monospace,monospace;letter-spacing:.08em}.cv6-live i{width:8px;height:8px;border-radius:50%;background:#39d98a;box-shadow:0 0 12px #39d98a}.cv6-workspace{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(300px,.7fr);gap:14px}.cv6-terminal-shell{background:#070b10;border:1px solid #263242;border-radius:14px;overflow:hidden;box-shadow:0 18px 45px rgba(0,0,0,.28);min-height:650px;display:flex;flex-direction:column}.cv6-titlebar{height:46px;background:#111820;border-bottom:1px solid #263242;display:flex;align-items:center;gap:8px;padding:0 14px;color:#aebdca;font:12px ui-monospace,monospace}.cv6-titlebar b{margin-right:auto;color:#e4edf4}.cv6-dot{width:11px;height:11px;border-radius:50%}.cv6-dot.red{background:#ff5f57}.cv6-dot.amber{background:#febc2e}.cv6-dot.green{background:#28c840}.cv6-terminal{flex:1;min-height:520px;max-height:650px;overflow:auto;padding:18px;background:radial-gradient(circle at top right,rgba(31,180,120,.07),transparent 30%),#070b10;color:#c9d7e2;font:14px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap}.cv6-banner{color:#63e6be;margin-bottom:14px}.cv6-prompt-line{color:#63e6be;white-space:pre-wrap}.cv6-command{color:#f2f6f8}.cv6-output{margin:4px 0 14px;color:#b8c7d1;background:transparent;border:0;padding:0;white-space:pre-wrap;font:inherit}.cv6-input-row{display:flex;align-items:center;gap:8px;border-top:1px solid #263242;background:#090f15;padding:12px 14px;font:14px ui-monospace,monospace}.cv6-shell-prompt{color:#63e6be;white-space:nowrap}.cv6-input-row input{flex:1;border:0;outline:0;background:transparent;color:#f4f7f9;font:inherit;min-width:80px}.cv6-cursor{color:#63e6be;animation:cv6blink 1s steps(1) infinite}@keyframes cv6blink{50%{opacity:0}}.cv6-case-panel{background:var(--card,#111827);border:1px solid rgba(128,128,128,.25);border-radius:14px;padding:18px;align-self:start;position:sticky;top:12px}.cv6-case-head{display:flex;justify-content:space-between;align-items:start}.cv6-case-head small,.cv6-stat-grid small{display:block;color:var(--muted,#8895a7);font-size:10px;letter-spacing:.1em}.cv6-case-head h3{margin:4px 0 16px;font-family:ui-monospace,monospace}.cv6-stat-grid{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-bottom:14px}.cv6-stat-grid>div{border:1px solid rgba(128,128,128,.2);border-radius:9px;padding:9px}.cv6-stat-grid b{display:block;margin-top:4px;font-family:ui-monospace,monospace}.cv6-progress{height:7px;background:rgba(128,128,128,.18);border-radius:10px;overflow:hidden;margin:12px 0 18px}.cv6-progress span{display:block;height:100%;width:0;background:linear-gradient(90deg,#22c55e,#38bdf8);transition:width .25s}.cv6-task{display:flex;gap:10px;padding:9px;margin:7px 0;border:1px solid rgba(128,128,128,.2);border-radius:9px}.cv6-task.done{border-color:rgba(57,217,138,.5)}.cv6-task.done b{color:#39d98a}.cv6-scope{margin:16px 0;padding:11px;border-left:3px solid #38bdf8;background:rgba(56,189,248,.07);border-radius:6px}.cv6-scope p{margin:4px 0 0;font-size:12px;color:var(--muted,#9ca3af)}.cv6-easy{border-color:rgba(70,200,120,.45)!important}.cv6-moderate{border-color:rgba(230,170,60,.55)!important}.cv6-hard{border-color:rgba(230,80,80,.55)!important}@media(max-width:980px){.cv6-workspace{grid-template-columns:1fr}.cv6-case-panel{position:static}.cv6-terminal-shell{min-height:560px}.cv6-terminal{min-height:430px}}`;document.head.appendChild(st);})();
// FRONTEND BUILD: 7.1.0 — BACKEND-AUTHORITATIVE CURRICULUM
// ============================================================
// CYBERLAB AI v7.3 — BACKEND-AUTHORITATIVE DYNAMIC LAB EXPERIENCE
// ============================================================
// Professional curriculum flow:
// Module → Lab → Overview / Tasks / Walkthrough / Resources
// → optional CyberBox → optional performance-gated flag.
//
// IMPORTANT:
// - Lab catalog/details come from backend/lab_engine.py.
// - Expected flags are never stored in this JavaScript.
// - CyberBox commands execute only through /api/labs/command.
// - Flag validation executes only through /api/labs/submit-flag.
// ============================================================
const CYBERLAB_V7 = {
    catalog: null,
    modules: {},
    labs: {},
    sessions: {},
    activeLab: null,
    activeTab: 'overview',
    terminalOpen: {},
    loading: false
};
const CYBERLAB_V7_MODULES = [
    'phishing', 'investigator', 'xss', 'sqli', 'password',
    'malware', 'virus', 'ransomware', 'social', 'weak', 'leakage'
];
function v7Api(path, options = {}) {
    return fetch(path, {
        ...options,
        headers: {
            'Content-Type': 'application/json',
            ...(options.headers || {})
        }
    }).then(async response => {
        let data = {};
        try { data = await response.json(); } catch (_) {}
        if (!response.ok) {
            throw new Error(data.detail || data.message || `Request failed (${response.status})`);
        }
        return data;
    });
}
async function v7LoadCatalog(force = false) {
    if (CYBERLAB_V7.catalog && !force) return CYBERLAB_V7.catalog;
    const data = await v7Api('/api/labs/catalog');
    CYBERLAB_V7.catalog = data;
    CYBERLAB_V7.modules = {};
    CYBERLAB_V7.labs = {};
    const rawModules = data.modules || {};
    Object.entries(rawModules).forEach(([moduleId, labs]) => {
        const list = Array.isArray(labs) ? labs : [];
        const moduleTitle = list[0]?.module_title || moduleId;
        const module = { id: moduleId, title: moduleTitle, labs: list, total_labs: list.length };
        CYBERLAB_V7.modules[moduleId] = module;
        list.forEach(lab => {
            CYBERLAB_V7.labs[lab.lab_id || lab.id] = {
                ...lab, id: lab.lab_id || lab.id, module_id: moduleId, module_title: moduleTitle, type: lab.lab_type || lab.type
            };
        });
    });
    return data;
}
function v7DifficultyClass(value = '') {
    return `v7-${String(value).toLowerCase().replace(/\s+/g, '-')}`;
}
function v7TypeLabel(type = '') {
    const map = {
        theory: 'Theory',
        practical: 'Practical',
        investigation: 'Investigation',
        challenge: 'Challenge'
    };
    return map[type] || type || 'Lab';
}
function v7EnvironmentRequired(lab) {
    return Boolean(
        lab?.cyberbox_required ||
        lab?.environment?.required
    );
}
function v7FlagRequired(lab) {
    return Boolean(
        lab?.flag_required ||
        lab?.completion?.flag_required
    );
}
function v7WalkthroughAvailable(lab) {
    return lab?.walkthrough !== false;
}
function v7ModuleProgress(module) {
    const labs = module?.labs || [];
    if (!labs.length) return {done: 0, total: 0, percent: 0};
    const done = labs.filter(lab => {
        const session = CYBERLAB_V7.sessions[lab.id];
        return Boolean(session?.status?.completed || session?.completed);
    }).length;
    return {
        done,
        total: labs.length,
        percent: Math.round((done / labs.length) * 100)
    };
}
async function v7RenderModule(moduleId) {
    const content = document.getElementById('content');
    if (!content) return;
    setTitle(
        'CyberLab Learning Path',
        'Loading curriculum from the backend...'
    );
    content.innerHTML = `
        <div class="card v7-loading">
            <h3>Loading training module...</h3>
            <p class="muted">Reading the latest lab curriculum and progress.</p>
        </div>
    `;
    try {
        await v7LoadCatalog();
        const module = CYBERLAB_V7.modules[moduleId];
        if (!module) {
            content.innerHTML = `
                <div class="card">
                    <h2>Module unavailable</h2>
                    <p class="muted">
                        The backend did not return this curriculum module.
                    </p>
                </div>
            `;
            return;
        }
        const progress = v7ModuleProgress(module);
        setTitle(
            module.title,
            `${module.subtitle || 'Cybersecurity learning module'} • ${module.total_labs || (module.labs || []).length} labs`
        );
        content.innerHTML = `
            <section class="card v7-module-hero">
                <div>
                    <div class="v7-eyebrow">LEARNING MODULE</div>
                    <h2>${esc(module.title)}</h2>
                    <p>${esc(module.subtitle || '')}</p>
                    <p class="muted">
                        Theory → Practical → Investigation → Challenge
                    </p>
                </div>
                <div class="v7-module-progress">
                    <div class="metric">${progress.done}/${progress.total}</div>
                    <div class="muted">Labs completed</div>
                    <div class="arena-progress-track">
                        <span class="arena-progress-fill" style="width:${progress.percent}%"></span>
                    </div>
                </div>
            </section>
            <div class="v7-path">
                ${(module.labs || []).map((lab, index) => `
                    <article class="card v7-lab-card">
                        <div class="v7-lab-card-top">
                            <span class="v7-lab-index">
                                ${String(index + 1).padStart(2, '0')}
                            </span>
                            <span class="badge ${v7DifficultyClass(lab.difficulty)}">
                                ${esc(lab.difficulty)}
                            </span>
                            <span class="badge v7-type-${esc(lab.type)}">
                                ${esc(v7TypeLabel(lab.type))}
                            </span>
                        </div>
                        <h3>${esc(lab.title)}</h3>
                        <p class="muted">
                            ${esc((lab.topics || []).slice(0, 4).join(' • '))}
                        </p>
                        <div class="v7-lab-meta">
                            <span>${esc(lab.estimated_minutes)} min</span>
                            <span>${esc(lab.xp)} XP</span>
                            <span>
                                ${v7EnvironmentRequired(lab)
                                    ? 'CyberBox required'
                                    : 'No CyberBox'}
                            </span>
                            <span>
                                ${v7FlagRequired(lab)
                                    ? 'Performance flag'
                                    : 'Objective completion'}
                            </span>
                        </div>
                        <button
                            class="btn"
                            type="button"
                            onclick="v7StartAndOpenLab('${esc(lab.id || lab.lab_id)}')"
                        >
                                Start Lab
                            </button>
                    </article>
                `).join('')}
            </div>
        `;
    } catch (error) {
        content.innerHTML = `
            <div class="clue bad">
                <b>Unable to load curriculum.</b><br>
                ${esc(error.message)}
            </div>
        `;
    }
}
window.v7StartAndOpenLab = async function(labId) {
    try {
        await v7OpenLab(labId);
        if (!CYBERLAB_V7.sessions[labId]?.session_id) {
            await v7StartLab(labId);
        }
        CYBERLAB_V7.activeTab = 'tasks';
        v7RenderLab();
    } catch (error) { toast(error.message); }
};
window.v7OpenLab = async function(labId) {
    try {
        await v7LoadCatalog();
        const publicLab = CYBERLAB_V7.labs[labId];
        if (!publicLab) throw new Error('Lab not found in curriculum.');
        let details = {};
        try {
            details = await v7Api(`/api/labs/${encodeURIComponent(labId)}/details`);
        } catch (_) {
            details = publicLab;
        }
        CYBERLAB_V7.activeLab = {
            ...publicLab,
            ...details
        };
        CYBERLAB_V7.activeTab = 'overview';
        v7RenderLab();
    } catch (error) {
        toast(error.message);
    }
};
function v7RenderLab() {
    const lab = CYBERLAB_V7.activeLab;
    const content = document.getElementById('content');
    if (!lab || !content) return;
    const current = CYBERLAB_V7.sessions[lab.id];
    const started = Boolean(current?.session_id);
    const envRequired = v7EnvironmentRequired(lab);
    const flagRequired = v7FlagRequired(lab);
    const terminalOpen = Boolean(CYBERLAB_V7.terminalOpen[lab.id]);
    setTitle(
        lab.title,
        `${lab.module_title || lab.module || 'CyberLab'} • ${v7TypeLabel(lab.type)} • ${lab.difficulty}`
    );
    content.innerHTML = `
        <div class="v7-lab-shell">
            <section class="card v7-active-lab">
                <div>
                    <div class="v7-eyebrow">ACTIVE LAB</div>
                    <h2>${esc(lab.title)}</h2>
                    <p class="muted">
                        ${esc((lab.topics || []).join(' • '))}
                    </p>
                </div>
                <div class="v7-active-status">
                    <span class="badge">${started ? 'In Progress' : 'Ready'}</span>
                    <div><b>Difficulty</b> ${esc(lab.difficulty)}</div>
                    <div><b>Estimated Time</b> ${esc(lab.estimated_minutes)} min</div>
                    <div><b>XP</b> ${esc(lab.xp)}</div>
                </div>
                <div class="row">
                    ${!started ? `
                        <button class="btn" onclick="v7StartLab('${esc(lab.id)}')">
                            Start Lab
                        </button>
                    ` : `
                        <button class="btn secondary" onclick="v7RefreshStatus('${esc(lab.id)}')">
                            Refresh Progress
                        </button>
                    `}
                    <button class="btn secondary" onclick="v7RenderModule('${esc(lab.module_id || lab.module)}')">
                        Back to Module
                    </button>
                </div>
            </section>
            <nav class="v7-tabs" aria-label="Lab sections">
                ${['overview', 'tasks', 'walkthrough', 'resources'].map(tab => `
                    <button
                        type="button"
                        class="v7-tab ${CYBERLAB_V7.activeTab === tab ? 'active' : ''}"
                        onclick="v7Tab('${tab}')"
                    >
                        ${tab[0].toUpperCase() + tab.slice(1)}
                    </button>
                `).join('')}
            </nav>
            <section id="v7TabPanel">
                ${v7TabHtml(lab, current)}
            </section>
            ${started && envRequired ? `
                <section class="card v7-environment-card">
                    <div>
                        <div class="v7-eyebrow">LAB ENVIRONMENT</div>
                        <h3>CyberBox</h3>
                        <p class="muted">
                            Safe isolated analyst workstation. Commands are processed
                            by the backend virtual lab engine, not your operating system.
                        </p>
                    </div>
                    <button class="btn" onclick="v7ToggleCyberBox('${esc(lab.id)}')">
                        ${terminalOpen ? 'Detach CyberBox' : 'Attach CyberBox'}
                    </button>
                </section>
                ${terminalOpen ? v7TerminalHtml(lab, current) : ''}
            ` : ''}
            ${started && flagRequired ? v7FlagHtml(lab, current) : ''}
        </div>
    `;
    if (terminalOpen) {
        const input = document.getElementById(`v7-command-${lab.id}`);
        if (input) {
            input.addEventListener('keydown', event => {
                if (event.key === 'Enter') {
                    event.preventDefault();
                    v7RunCommand(lab.id);
                }
            });
        }
    }
}
function v7TabHtml(lab, session) {
    const tab = CYBERLAB_V7.activeTab;
    const objectives = lab.objectives || session?.objectives || [];
    const topics = lab.topics || [];
    const walkthrough = lab.walkthrough || {};
    const resources = lab.resources || [];
    if (tab === 'overview') {
        return `
            <div class="card">
                <h3>Lab Overview</h3>
                <p>
                    This ${esc(v7TypeLabel(lab.type).toLowerCase())} lab covers
                    ${esc(topics.join(', ') || lab.title)}.
                </p>
                <h4>Learning Objectives</h4>
                <ul>
                    ${objectives.map(item => `<li>${esc(item)}</li>`).join('')}
                </ul>
                <div class="v7-info-grid">
                    <div><span>Environment</span><b>${v7EnvironmentRequired(lab) ? 'CyberBox' : 'Not required'}</b></div>
                    <div><span>Completion</span><b>${v7FlagRequired(lab) ? 'Performance + Flag' : 'Objectives'}</b></div>
                    <div><span>Walkthrough</span><b>${v7WalkthroughAvailable(lab) ? 'Available' : 'Unavailable'}</b></div>
                </div>
            </div>
        `;
    }
    if (tab === 'tasks') {
        const status = session?.status || session || {};
        const progress = status.progress || {};
        const completed = progress.completed || [];
        return `
            <div class="card">
                <h3>Tasks</h3>
                <ol class="v7-task-list">
                    ${objectives.map((item, index) => `
                        <li class="${completed.includes(item) ? 'done' : ''}">
                            <span>${String(index + 1).padStart(2, '0')}</span>
                            <div>${esc(item)}</div>
                        </li>
                    `).join('')}
                </ol>
                ${lab.type === 'theory' && session?.session_id ? `
                    <div class="v7-theory-answer">
                        <h4>Knowledge Check</h4>
                        <p class="muted">
                            Use the answer command to submit the concept requested by the lab.
                        </p>
                        <div class="row">
                            <input
                                id="v7-theory-answer-${lab.id}"
                                class="input"
                                placeholder="Enter your answer"
                                autocomplete="off"
                            >
                            <button class="btn" onclick="v7SubmitTheory('${esc(lab.id)}')">
                                Submit Answer
                            </button>
                        </div>
                    </div>
                ` : ''}
            </div>
        `;
    }
    if (tab === 'walkthrough') {
        const locked = walkthrough?.locked === true;
        const steps = walkthrough?.steps || [];
        return `
            <div class="card">
                <h3>Walkthrough</h3>
                ${locked ? `
                    <div class="clue">
                        Challenge walkthrough is intentionally limited.
                        Use hints and investigate the evidence first.
                    </div>
                ` : `
                    <div class="v7-walkthrough">
                        ${steps.map((step, index) => `
                            <div class="v7-walk-step">
                                <span>${String(index + 1).padStart(2, '0')}</span>
                                <p>${esc(step)}</p>
                            </div>
                        `).join('') || '<p class="muted">Follow the lab objectives in order.</p>'}
                    </div>
                `}
            </div>
        `;
    }
    return `
        <div class="card">
            <h3>Resources</h3>
            <p class="muted">
                Review the concepts, evidence notes and safe defensive guidance
                supplied by this training room.
            </p>
            ${resources.length ? `
                <ul>${resources.map(item => `<li>${esc(item)}</li>`).join('')}</ul>
            ` : `
                <ul>
                    ${topics.map(item => `<li>${esc(item)}</li>`).join('')}
                </ul>
            `}
        </div>
    `;
}
window.v7Tab = function(tab) {
    CYBERLAB_V7.activeTab = tab;
    v7RenderLab();
};
window.v7StartLab = async function(labId) {
    try {
        const data = await v7Api('/api/labs/start', {
            method: 'POST',
            body: JSON.stringify({lab_id: labId})
        });
        CYBERLAB_V7.sessions[labId] = {
            ...data,
            status: data
        };
        toast('Lab started.');
        v7RenderLab();
    } catch (error) {
        toast(error.message);
    }
};
window.v7RefreshStatus = async function(labId) {
    const session = CYBERLAB_V7.sessions[labId];
    if (!session?.session_id) return;
    try {
        const status = await v7Api(
            `/api/labs/${encodeURIComponent(session.session_id)}/status`
        );
        session.status = status;
        Object.assign(session, status);
        v7RenderLab();
    } catch (error) {
        toast(error.message);
    }
};
window.v7ToggleCyberBox = function(labId) {
    CYBERLAB_V7.terminalOpen[labId] = !CYBERLAB_V7.terminalOpen[labId];
    v7RenderLab();
};
function v7TerminalHtml(lab, session) {
    return `
        <section class="card v7-terminal-card">
            <div class="v7-terminal-head">
                <div>
                    <span class="v7-terminal-dot"></span>
                    CyberBox / analyst
                </div>
                <span class="muted">isolated training range</span>
            </div>
            <pre id="v7-terminal-output-${lab.id}" class="terminal v7-terminal-output">$ briefing
Type a safe lab command to begin.</pre>
            <div class="v7-terminal-input">
                <span>$</span>
                <input
                    id="v7-command-${lab.id}"
                    class="input"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder="briefing"
                >
                <button class="btn" onclick="v7RunCommand('${esc(lab.id)}')">
                    Run
                </button>
            </div>
            <div class="v7-command-help">
                ${['briefing','target',...(lab.commands || lab.skills || []),'evidence','report','hint'].join(' · ')}
            </div>
        </section>
    `;
}
window.v7RunCommand = async function(labId) {
    const session = CYBERLAB_V7.sessions[labId];
    const input = document.getElementById(`v7-command-${labId}`);
    const output = document.getElementById(`v7-terminal-output-${labId}`);
    if (!session?.session_id || !input || !output) return;
    const command = input.value.trim();
    if (!command) return;
    input.value = '';
    output.textContent += `\n\n$ ${command}`;
    try {
        const result = await v7Api('/api/labs/command', {
            method: 'POST',
            body: JSON.stringify({
                session_id: session.session_id,
                command
            })
        });
        output.textContent += `\n${result.output || result.message || JSON.stringify(result, null, 2)}`;
        output.scrollTop = output.scrollHeight;
        await v7RefreshStatusSilent(labId);
    } catch (error) {
        output.textContent += `\nError: ${error.message}`;
        output.scrollTop = output.scrollHeight;
    }
};
async function v7RefreshStatusSilent(labId) {
    const session = CYBERLAB_V7.sessions[labId];
    if (!session?.session_id) return;
    try {
        const status = await v7Api(
            `/api/labs/${encodeURIComponent(session.session_id)}/status`
        );
        session.status = status;
        Object.assign(session, status);
    } catch (_) {}
}
window.v7SubmitTheory = async function(labId) {
    const session = CYBERLAB_V7.sessions[labId];
    const input = document.getElementById(`v7-theory-answer-${labId}`);
    if (!session?.session_id || !input) return;
    const answer = input.value.trim();
    if (!answer) {
        toast('Enter an answer first.');
        return;
    }
    try {
        const result = await v7Api('/api/labs/command', {
            method: 'POST',
            body: JSON.stringify({
                session_id: session.session_id,
                command: `answer ${answer}`
            })
        });
        toast(result.message || result.output || 'Answer submitted.');
        await v7RefreshStatus(labId);
    } catch (error) {
        toast(error.message);
    }
};
function v7FlagHtml(lab, session) {
    const status = session?.status || session || {};
    const revealed = Boolean(
        status.flag_revealed ||
        status.performance_gate_passed ||
        status.flag_available
    );
    return `
        <section class="card v7-flag-card">
            <div class="v7-eyebrow">CHALLENGE OBJECTIVE</div>
            <h3>Performance-Gated Flag</h3>
            <p class="muted">
                ${revealed
                    ? 'Your investigation performance unlocked the challenge flag. Submit the recovered value below.'
                    : 'The flag remains locked until the required evidence and verdict performance is completed.'}
            </p>
            ${revealed ? `
                <div class="row">
                    <input
                        id="v7-flag-${lab.id}"
                        class="input"
                        placeholder="FLAG{...}"
                        autocomplete="off"
                    >
                    <button class="btn" onclick="v7SubmitFlag('${esc(lab.id)}')">
                        Submit Flag
                    </button>
                </div>
            ` : `
                <div class="clue">
                    Complete the required investigation objectives first.
                </div>
            `}
        </section>
    `;
}
window.v7SubmitFlag = async function(labId) {
    const session = CYBERLAB_V7.sessions[labId];
    const input = document.getElementById(`v7-flag-${labId}`);
    if (!session?.session_id || !input) return;
    const flag = input.value.trim();
    if (!flag) {
        toast('Enter the recovered flag.');
        return;
    }
    try {
        const result = await v7Api('/api/labs/submit-flag', {
            method: 'POST',
            body: JSON.stringify({
                session_id: session.session_id,
                flag
            })
        });
        toast(
            result.valid || result.success
                ? 'Flag accepted. Challenge completed.'
                : (result.message || 'Flag rejected.')
        );
        await v7RefreshStatus(labId);
    } catch (error) {
        toast(error.message);
    }
};
// Override the old local-authority room renderers.
// The original awareness demos remain in this file as supporting content,
// but module navigation now opens the backend v7.1 curriculum.
CYBERLAB_V7_MODULES.forEach(moduleId => {
    renderers[moduleId] = () => v7RenderModule(moduleId);
});
// Professional v7.1 component styling injected here so the updated
// script works even before style.css receives its dedicated v7 pass.
(function v7InjectStyles() {
    if (document.getElementById('cyberlab-v7-styles')) return;
    const style = document.createElement('style');
    style.id = 'cyberlab-v7-styles';
    style.textContent = `
        .v7-module-hero,.v7-active-lab,.v7-environment-card{
            display:flex;align-items:flex-start;justify-content:space-between;
            gap:24px;flex-wrap:wrap
        }
        .v7-eyebrow{font-size:.72rem;font-weight:800;letter-spacing:.14em;opacity:.65}
        .v7-module-progress{min-width:190px}
        .v7-path{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-top:16px}
        .v7-lab-card{display:flex;flex-direction:column;gap:12px;min-height:270px}
        .v7-lab-card .btn{margin-top:auto}
        .v7-lab-card-top,.v7-lab-meta{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
        .v7-lab-index{font-weight:800;opacity:.55}
        .v7-lab-meta{font-size:.78rem;opacity:.78}
        .v7-lab-meta span{padding:5px 8px;border:1px solid rgba(127,127,127,.22);border-radius:8px}
        .v7-tabs{display:flex;gap:6px;overflow:auto;margin:16px 0}
        .v7-tab{border:0;background:transparent;padding:10px 16px;border-radius:8px;cursor:pointer;font:inherit}
        .v7-tab.active{background:rgba(80,120,255,.14);font-weight:800}
        .v7-info-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:18px}
        .v7-info-grid>div{padding:12px;border:1px solid rgba(127,127,127,.2);border-radius:10px;display:flex;flex-direction:column;gap:4px}
        .v7-info-grid span{font-size:.78rem;opacity:.65}
        .v7-task-list{display:grid;gap:10px;padding-left:0;list-style:none}
        .v7-task-list li{display:flex;gap:12px;padding:12px;border:1px solid rgba(127,127,127,.2);border-radius:10px}
        .v7-task-list li>span{font-weight:800;opacity:.55}
        .v7-task-list li.done{opacity:.65}
        .v7-walkthrough{display:grid;gap:10px}
        .v7-walk-step{display:grid;grid-template-columns:42px 1fr;gap:10px;align-items:start}
        .v7-walk-step>span{font-weight:800;opacity:.55}
        .v7-walk-step p{margin:0}
        .v7-terminal-card{padding:0!important;overflow:hidden}
        .v7-terminal-head{display:flex;justify-content:space-between;padding:12px 16px;border-bottom:1px solid rgba(127,127,127,.2);font-family:ui-monospace,monospace}
        .v7-terminal-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#33c76f;margin-right:8px}
        .v7-terminal-output{min-height:300px;max-height:480px;overflow:auto;margin:0;border-radius:0}
        .v7-terminal-input{display:grid;grid-template-columns:auto 1fr auto;gap:10px;align-items:center;padding:12px 16px}
        .v7-terminal-input>span{font-family:ui-monospace,monospace;font-weight:800}
        .v7-command-help{padding:0 16px 14px;font-size:.76rem;opacity:.58;font-family:ui-monospace,monospace}
        .v7-flag-card{border-style:dashed}
        .v7-theory-answer{margin-top:18px}
        @media(max-width:720px){
            .v7-module-hero,.v7-active-lab,.v7-environment-card{display:block}
            .v7-module-progress{margin-top:16px}
        }
    `;
    document.head.appendChild(style);
})();
// v7.3 final runtime authority: no generic Open Case / Learn-Lab legacy screens.
window.addEventListener('DOMContentLoaded', () => {
    CYBERLAB_V7_MODULES.forEach(moduleId => {
        renderers[moduleId] = () => v7RenderModule(moduleId);
    });
});
/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Description: CyberLab AI v8 frontend curriculum override.
Flow: Learn -> AI Safe/Risk practice -> 10 Labs -> CyberBox -> Walkthrough -> Flag.
============================================================ */
const CYBERLAB_V8_MODULES=new Set(['phishing','investigator','xss','sqli','password','malware','virus','ransomware','social','weak','leakage']);
const CYBERLAB_V8_STATE={module:null,learning:null,catalog:null,lab:null,session:null,learnIndex:0};
async function v8Json(url,options={}){
    const response=await fetch(url,options);
    let data={};
    try{data=await response.json();}catch(_){}
    if(!response.ok)throw new Error(data.detail||`Request failed (${response.status})`);
    return data;
}
function v8Escape(value){return esc(value??'');}
function v8List(value){
    if(Array.isArray(value))return value;
    if(value&&typeof value==='object')return Object.values(value);
    return value?[value]:[];
}
function v8ModuleLabs(catalog,module){
    if(Array.isArray(catalog))return catalog.filter(x=>(x.module||x.module_id)===module);
    if(catalog&&Array.isArray(catalog.labs))return catalog.labs.filter(x=>(x.module||x.module_id)===module);
    if(catalog&&catalog.modules){
        const entry=Array.isArray(catalog.modules)?catalog.modules.find(x=>(x.id||x.module)===module):catalog.modules[module];
        if(entry)return entry.labs||entry.rooms||[];
    }
    if(catalog&&catalog[module])return catalog[module].labs||catalog[module].rooms||[];
    return [];
}
function v8LearningItems(data){
    if(Array.isArray(data))return data;
    for(const key of ['learning','items','topics','activities','lessons','content']){
        if(Array.isArray(data?.[key]))return data[key];
    }
    return [];
}
function v8LabId(lab){return lab.id||lab.lab_id||lab.slug||'';}
function v8LabTitle(lab,index){return lab.title||lab.name||`Lab ${index+1}`;}
async function renderV8Module(module){
    CYBERLAB_V8_STATE.module=module;
    setTitle(`${views.find(v=>v[0]===module)?.[1]||module} Room`,'Learn first, then practice in 10 hands-on labs with walkthroughs and dynamic flags.');
    const content=document.getElementById('content');
    content.innerHTML='<div class="card"><h2>Loading AI-powered room...</h2><p class="muted">Preparing learning activities and practical labs.</p></div>';
    try{
        const [learning,catalog]=await Promise.all([
            v8Json(`/api/labs/modules/${encodeURIComponent(module)}/learning`),
            v8Json('/api/labs/catalog')
        ]);
        CYBERLAB_V8_STATE.learning=learning;
        CYBERLAB_V8_STATE.catalog=catalog;
        CYBERLAB_V8_STATE.learnIndex=0;
        v8RenderRoom();
    }catch(error){
        content.innerHTML=`<div class="clue bad"><b>Unable to load room.</b><br>${v8Escape(error.message)}</div>`;
    }
}
function v8RenderRoom(){
    const module=CYBERLAB_V8_STATE.module;
    const learning=CYBERLAB_V8_STATE.learning||{};
    const items=v8LearningItems(learning);
    const labs=v8ModuleLabs(CYBERLAB_V8_STATE.catalog,module).slice(0,10);
    const title=learning.title||learning.module_title||views.find(v=>v[0]===module)?.[1]||module;
    document.getElementById('content').innerHTML=`
    <div class="card">
        <span class="badge">AI-POWERED ROOM</span>
        <h2>${v8Escape(title)}</h2>
        <p>${v8Escape(learning.description||'Learn the security concepts first, classify realistic evidence, then complete the practical labs.')}</p>
        <div class="row"><button class="btn" onclick="v8OpenLearn()">Start Learning</button><button class="btn secondary" onclick="v8OpenLabs()">View 10 Labs</button></div>
    </div>
    <div class="two">
        <div class="card"><span class="badge">SECTION 1</span><h3>Learn</h3><div class="metric">${items.length||'20+'}</div><p>AI-powered concepts, examples and Safe/Risk decisions before practical work.</p><button class="btn" onclick="v8OpenLearn()">Open Learn</button></div>
        <div class="card"><span class="badge">SECTION 2</span><h3>Hands-on Labs</h3><div class="metric">${labs.length||10}</div><p>Different tools, methods, CyberBox tasks, walkthrough and flag submission.</p><button class="btn" onclick="v8OpenLabs()">Open Labs</button></div>
    </div>`;
}
window.v8OpenLearn=()=>{CYBERLAB_V8_STATE.learnIndex=0;v8RenderLearn();};
function v8RenderLearn(){
    const data=CYBERLAB_V8_STATE.learning||{};
    const items=v8LearningItems(data);
    const index=Math.min(CYBERLAB_V8_STATE.learnIndex,Math.max(0,items.length-1));
    const item=items[index]||{};
    const scenario=item.scenario||item.example||item.question||item.prompt||item.text||item.content||item.description||'Review this learning activity and decide whether the evidence is safe or risky.';
    const concept=item.title||item.topic||item.name||`Learning Activity ${index+1}`;
    document.getElementById('content').innerHTML=`
    <div class="card">
        <div class="row"><button class="btn secondary" onclick="v8RenderRoom()">← Room</button><span class="badge">LEARN ${index+1}/${Math.max(items.length,1)}</span></div>
        <h2>${v8Escape(concept)}</h2>
        <p>${v8Escape(item.lesson||item.explanation||item.summary||item.description||'Study the evidence carefully before making a security decision.')}</p>
    </div>
    <div class="card">
        <h3>AI Learning Activity</h3>
        <div class="clue">${v8Escape(scenario)}</div>
        <p class="muted">Classify the evidence. The explanation appears after your decision.</p>
        <div class="row"><button class="btn" onclick="v8JudgeLearn('safe')">Mark Safe</button><button class="btn danger" onclick="v8JudgeLearn('risk')">Mark as Risk</button></div>
        <div id="v8LearnFeedback"></div>
    </div>
    <div class="row"><button class="btn secondary" onclick="v8PrevLearn()">← Previous</button><button class="btn" onclick="v8NextLearn()">Next →</button><button class="btn secondary" onclick="v8OpenLabs()">Go to Labs →</button></div>`;
}
window.v8JudgeLearn=(choice)=>{
    const items=v8LearningItems(CYBERLAB_V8_STATE.learning||{});
    const item=items[CYBERLAB_V8_STATE.learnIndex]||{};
    const expected=String(item.verdict||item.answer||item.classification||item.label||item.risk||'').toLowerCase();
    const normalizedExpected=/risk|phish|unsafe|malicious|suspicious/.test(expected)?'risk':/safe|legit|benign/.test(expected)?'safe':'';
    const correct=!normalizedExpected||choice===normalizedExpected;
    const explanation=item.why||item.explanation||item.feedback||item.reason||item.ai_explanation||'Use multiple indicators and verify suspicious requests through a trusted independent channel.';
    const box=document.getElementById('v8LearnFeedback');
    box.innerHTML=`<div class="clue ${correct?'':'bad'}"><b>${correct?'Correct':'Review the evidence again'}.</b><br>${v8Escape(explanation)}</div>`;
};
window.v8PrevLearn=()=>{CYBERLAB_V8_STATE.learnIndex=Math.max(0,CYBERLAB_V8_STATE.learnIndex-1);v8RenderLearn();};
window.v8NextLearn=()=>{const n=v8LearningItems(CYBERLAB_V8_STATE.learning||{}).length;CYBERLAB_V8_STATE.learnIndex=Math.min(Math.max(0,n-1),CYBERLAB_V8_STATE.learnIndex+1);v8RenderLearn();};
window.v8RenderRoom=v8RenderRoom;
window.v8OpenLabs=()=>{
    const labs=v8ModuleLabs(CYBERLAB_V8_STATE.catalog,CYBERLAB_V8_STATE.module).slice(0,10);
    document.getElementById('content').innerHTML=`
    <div class="card"><div class="row"><button class="btn secondary" onclick="v8RenderRoom()">← Room</button><span class="badge">10 HANDS-ON LABS</span></div><h2>Practice Labs</h2><p>Each lab uses its own tools, methods and objectives. Start a lab to open its guided practical environment.</p></div>
    <div class="grid">${labs.map((lab,i)=>`<div class="card"><span class="badge">LAB ${String(i+1).padStart(2,'0')}</span><h3>${v8Escape(v8LabTitle(lab,i))}</h3><p class="muted">${v8Escape(lab.description||lab.objective||'Hands-on defensive cybersecurity practice.')}</p><div class="row"><span class="pill">${v8Escape(lab.difficulty||'Practical')}</span><span class="pill">${v8Escape(lab.estimated_minutes||lab.duration||'20')} min</span></div><button class="btn" onclick="v8StartLab('${v8Escape(v8LabId(lab))}')">Start Lab</button></div>`).join('')}</div>`;
};
window.v8StartLab=async(labId)=>{
    const content=document.getElementById('content');
    content.innerHTML='<div class="card"><h2>Starting lab...</h2></div>';
    try{
        const details=await v8Json(`/api/labs/details/${encodeURIComponent(labId)}`);
        const session=await v8Json('/api/labs/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({lab_id:labId})});
        CYBERLAB_V8_STATE.lab=details;
        CYBERLAB_V8_STATE.session=session;
        v8RenderLab();
    }catch(error){content.innerHTML=`<div class="clue bad"><b>Lab could not start.</b><br>${v8Escape(error.message)}</div>`;}
};
function v8RenderLab(){
    const lab=CYBERLAB_V8_STATE.lab||{};
    const session=CYBERLAB_V8_STATE.session||{};
    const tools=v8List(lab.tools||lab.required_tools||lab.tool_plan);
    const tasks=v8List(lab.tasks||lab.objectives||lab.steps);
    const walkthrough=v8List(lab.walkthrough||lab.walkthrough_steps);
    document.getElementById('content').innerHTML=`
    <div class="card"><div class="row"><button class="btn secondary" onclick="v8OpenLabs()">← Labs</button><span class="badge">${v8Escape(lab.difficulty||'PRACTICAL')}</span></div><h2>${v8Escape(lab.title||lab.name||'CyberLab')}</h2><p>${v8Escape(lab.description||lab.briefing||lab.objective||'Complete the investigation using the provided safe training environment.')}</p></div>
    <div class="two">
        <div class="card"><h3>Tasks</h3>${tasks.length?`<ol>${tasks.map(x=>`<li>${v8Escape(typeof x==='object'?(x.title||x.task||x.description||JSON.stringify(x)):x)}</li>`).join('')}</ol>`:'<p>Follow the lab briefing and collect the required evidence.</p>'}<h4>Tools / Methods</h4><div>${tools.length?tools.map(x=>`<span class="pill">${v8Escape(typeof x==='object'?(x.name||x.tool||JSON.stringify(x)):x)}</span>`).join(' '):'<span class="muted">Lab-specific tools are provided by the CyberBox.</span>'}</div></div>
        <div class="card"><h3>Walkthrough</h3>${walkthrough.length?`<ol>${walkthrough.map(x=>`<li>${v8Escape(typeof x==='object'?(x.text||x.step||x.description||JSON.stringify(x)):x)}</li>`).join('')}</ol>`:'<p class="muted">Use the room guidance and terminal help command for step-by-step assistance.</p>'}</div>
    </div>
    <div class="card"><h3>CyberBox</h3><p class="muted">Isolated training terminal. Commands are interpreted by the backend lab engine and are specific to this lab.</p><div id="v8Terminal" class="terminal">${v8Escape(session.banner||session.message||'CyberBox attached. Type help to inspect the available commands.')}</div><div class="row" style="margin-top:12px"><input id="v8Command" class="input" style="flex:1" placeholder="Enter lab command"><button class="btn" onclick="v8RunCommand()">Run</button></div></div>
    <div class="card"><h3>Flag Submission</h3><p>Complete the required practical evidence first. The backend controls when the dynamic flag becomes available.</p><div class="row"><input id="v8Flag" class="input" style="flex:1" placeholder="FLAG{...}"><button class="btn" onclick="v8SubmitFlag()">Submit Flag</button></div><div id="v8FlagResult"></div></div>`;
};
window.v8RunCommand=async()=>{
    const input=document.getElementById('v8Command');
    const terminal=document.getElementById('v8Terminal');
    const command=input.value.trim();
    if(!command)return;
    const sid=CYBERLAB_V8_STATE.session?.session_id||CYBERLAB_V8_STATE.session?.id;
    try{
        const data=await v8Json('/api/labs/command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:sid,command})});
        terminal.textContent+=`\ncyberbox$ ${command}\n${data.output||data.message||JSON.stringify(data,null,2)}`;
        terminal.scrollTop=terminal.scrollHeight;
        input.value='';
    }catch(error){terminal.textContent+=`\n[error] ${error.message}`;}
};
window.v8SubmitFlag=async()=>{
    const sid=CYBERLAB_V8_STATE.session?.session_id||CYBERLAB_V8_STATE.session?.id;
    const flag=document.getElementById('v8Flag').value.trim();
    const box=document.getElementById('v8FlagResult');
    try{
        const data=await v8Json('/api/labs/submit-flag',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:sid,flag})});
        box.innerHTML=`<div class="clue ${data.correct===false||data.success===false?'bad':''}"><b>${v8Escape(data.message||data.status||(data.correct?'Correct flag':'Flag submitted'))}</b></div>`;
    }catch(error){box.innerHTML=`<div class="clue bad">${v8Escape(error.message)}</div>`;}
};
/* Replace legacy per-module screens with the backend-authoritative v8 room. */
for(const module of CYBERLAB_V8_MODULES){renderers[module]=()=>renderV8Module(module);}

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 9.0 Final Learning + Labs + Real OSINT Investigator
Description: Backend-authoritative Learn -> AI Coach -> Labs flow.
============================================================ */
const CYBERLAB_V9={module:null,catalog:null,learning:null,learnSession:null,currentItem:null,answered:0,total:0,score:0};
async function v9Json(url,options={}){const r=await fetch(url,options);let d={};try{d=await r.json()}catch(_){ }if(!r.ok)throw new Error(d.detail||`Request failed (${r.status})`);return d}
function v9e(v){return typeof esc==='function'?esc(v??''):String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function v9Labs(c,m){if(c?.modules?.[m])return c.modules[m];if(Array.isArray(c?.labs))return c.labs.filter(x=>(x.module||x.module_id)===m);return []}
async function v9OpenRoom(module){CYBERLAB_V9.module=module;const content=document.getElementById('content');content.innerHTML='<div class="card"><h2>Loading learning room...</h2></div>';try{const [learning,catalog]=await Promise.all([v9Json(`/api/learning/${encodeURIComponent(module)}`),v9Json('/api/labs/catalog')]);CYBERLAB_V9.learning=learning;CYBERLAB_V9.catalog=catalog;setTitle?.(`${learning.module_title||module} Room`,'Learning scenarios and AI Coach first, then 10 practical labs.');v9RenderLearningHome()}catch(e){content.innerHTML=`<div class="clue bad"><b>Unable to load room.</b><br>${v9e(e.message)}</div>`}}
function v9RenderLearningHome(){const d=CYBERLAB_V9.learning||{};const osint=CYBERLAB_V9.module==='investigator'?`<div class="real-investigator"><div class="investigator-head"><div><span class="badge">REAL PASSIVE INVESTIGATOR</span><h2>Investigate a Suspicious URL</h2><p class="investigator-subtitle">Real URL, DNS/IP, RDAP, TLS, threat-intelligence, ML, risk and AI explanation using the existing backend pipeline.</p></div></div><div class="investigator-input-row"><input id="v9OsintUrl" type="url" placeholder="https://suspicious-example.com/login"><button class="btn" onclick="v9Investigate()">Investigate</button></div><div id="v9OsintResults"></div></div>`:'';document.getElementById('content').innerHTML=`<div class="learning-room"><div class="learning-room-header"><div><span class="badge">LEARNING FIRST</span><h2>${v9e(d.module_title||CYBERLAB_V9.module)}</h2><p class="muted">Study different examples, make a defensive decision, and receive backend AI Coach feedback.</p></div><span class="learning-score">${d.learning_count||0} scenarios</span></div><button class="btn" onclick="v9StartLearning()">Start Learning</button></div>${osint}`}
window.v9StartLearning=async()=>{try{const x=await v9Json('/api/learning/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({module:CYBERLAB_V9.module})});CYBERLAB_V9.learnSession=x.session_id;CYBERLAB_V9.currentItem=x.item;CYBERLAB_V9.answered=0;CYBERLAB_V9.total=x.total;CYBERLAB_V9.score=0;v9RenderScenario()}catch(e){toast?.(e.message)}};
function v9RenderScenario(){const i=CYBERLAB_V9.currentItem;if(!i)return;const pct=CYBERLAB_V9.total?Math.round(CYBERLAB_V9.answered/CYBERLAB_V9.total*100):0;document.getElementById('content').innerHTML=`<div class="learning-shell"><div class="learning-progress-head"><span>Learning Progress: ${CYBERLAB_V9.answered} / ${CYBERLAB_V9.total}</span><span class="learning-score">Knowledge Score: ${CYBERLAB_V9.score}%</span></div><div class="learning-progress-track"><div class="learning-progress-fill" style="width:${pct}%"></div></div><div class="learning-scenario"><div class="learning-scenario-head"><span class="learning-scenario-number">Scenario ${String(i.number||CYBERLAB_V9.answered+1).padStart(2,'0')}</span><span class="badge">AI COACH READY</span></div><h3>${v9e(i.title)}</h3><div class="learning-context">${v9e(i.scenario)}</div><div class="learning-question">${v9e(i.question||'Choose your assessment.')}</div><div class="learning-actions">${(i.choices||[]).map(c=>`<button class="learning-choice" onclick="v9AnswerLearning(${JSON.stringify(c).replace(/"/g,'&quot;')})">${v9e(c)}</button>`).join('')}</div><div id="v9Coach"></div></div></div>`}
window.v9AnswerLearning=async(choice)=>{document.querySelectorAll('.learning-choice').forEach(b=>b.disabled=true);try{const r=await v9Json('/api/learning/answer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:CYBERLAB_V9.learnSession,item_id:CYBERLAB_V9.currentItem.id,choice})});CYBERLAB_V9.answered=r.answered;CYBERLAB_V9.score=r.score;const c=r.ai_coach||{};document.getElementById('v9Coach').innerHTML=`<div class="ai-coach-panel"><div class="ai-coach-head"><h3>AI Coach</h3><span class="ai-coach-badge">${v9e(r.result)}</span></div><div class="ai-coach-summary">Risk Level: ${v9e(c.risk_level||'Contextual')}</div><p class="ai-coach-reason">${v9e(c.explanation||'Review the available evidence.')}</p><div class="ai-coach-indicators">${(c.indicators||[]).map(x=>`<div class="ai-coach-indicator">${v9e(x)}</div>`).join('')}</div><div class="learning-next-row">${r.completed?'<button class="btn move-to-labs" onclick="v9LearningComplete()">Complete Learning →</button>':'<button class="btn" onclick="v9NextScenario()">Next Scenario →</button>'}</div></div>`;CYBERLAB_V9.currentItem=r.next_item}catch(e){toast?.(e.message);document.querySelectorAll('.learning-choice').forEach(b=>b.disabled=false)}};
window.v9NextScenario=()=>v9RenderScenario();
window.v9LearningComplete=()=>{document.getElementById('content').innerHTML=`<div class="learning-complete"><div class="learning-complete-mark">✓</div><h2>Learning Completed</h2><p>${CYBERLAB_V9.answered} / ${CYBERLAB_V9.total} scenarios completed</p><div class="learning-score">Knowledge Score: ${CYBERLAB_V9.score}%</div><button class="btn move-to-labs" onclick="v9OpenLabs()">MOVE TOWARDS LABS</button></div>`};
window.v9OpenLabs=()=>{const labs=v9Labs(CYBERLAB_V9.catalog,CYBERLAB_V9.module).slice(0,10);document.getElementById('content').innerHTML=`<div class="labs-stage"><div class="labs-stage-head"><div><span class="badge">PRACTICAL STAGE</span><h2>${v9e(CYBERLAB_V9.learning?.module_title||'Room')} — 10 Practical Labs</h2></div><button class="btn secondary" onclick="v9RenderLearningHome()">← Learning</button></div><div class="practical-lab-grid">${labs.map((l,i)=>`<div class="practical-lab-card"><span class="lab-number">LAB ${String(i+1).padStart(2,'0')}</span><h3>${v9e(l.title||l.name||`Lab ${i+1}`)}</h3><p>${v9e(l.description||'Hands-on defensive investigation using the isolated CyberBox.')}</p><div class="lab-card-actions"><span class="pill">${v9e(l.difficulty||'Practical')}</span><button class="btn" onclick="v8StartLab('${v9e(l.lab_id||l.id)}')">Start Lab</button></div></div>`).join('')}</div></div>`};
window.v9Investigate=async()=>{const input=document.getElementById('v9OsintUrl'),box=document.getElementById('v9OsintResults');const url=input?.value?.trim();if(!url)return toast?.('Enter a suspicious URL first.');if(box.dataset.cyberlabBusy==='true')return;box.dataset.cyberlabBusy='true';box.innerHTML='<div class="investigator-results">Running real passive investigation...</div>';try{const d=await cyberLabFetchAnalysis(url,{});const pick=(o,...keys)=>{for(const k of keys)if(o?.[k]!==undefined&&o?.[k]!==null)return o[k];return 'Unavailable'};const block=(title,value)=>`<div class="investigator-result-card"><h4>${title}</h4><pre class="muted" style="white-space:pre-wrap;margin:0">${v9e(typeof value==='string'?value:JSON.stringify(value,null,2))}</pre></div>`;box.innerHTML=`<div class="investigator-results"><div class="investigator-result-grid">${block('URL Analysis',pick(d,'url_analysis','url','features'))}${block('DNS / IP OSINT',pick(d,'osint','dns','host_intelligence'))}${block('Domain / RDAP',pick(d,'domain','domain_analysis','rdap'))}${block('SSL / TLS',pick(d,'ssl','tls','ssl_analysis'))}${block('Threat Intelligence',pick(d,'threat_intel','reputation'))}${block('ML Prediction',pick(d,'ml','prediction','ml_prediction'))}${block('Risk Correlation',pick(d,'risk','risk_score'))}${block('AI Explanation',pick(d,'ai_explanation','explanation','recommendation'))}</div></div>`}catch(e){box.innerHTML=`<div class="clue bad"><b>Investigation failed.</b><br>${v9e(e.message)}</div>`}finally{box.dataset.cyberlabBusy='false'}};
window.addEventListener('DOMContentLoaded',()=>{if(typeof renderers!=='undefined'){['phishing','investigator','xss','sqli','password','malware','virus','ransomware','social','weak','leakage'].forEach(m=>{renderers[m]=()=>v9OpenRoom(m)})}});

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 10.0
Description: Final room UX authority.
Scenario first -> AI Coach -> scroll/swipe to Learn or 10 Practical Labs anytime.
AI/OSINT also keeps the real passive /api/analyze investigator.
============================================================ */
const CL10_MODULES=['phishing','investigator','xss','sqli','password','malware','virus','ransomware','social','weak','leakage'];
const CL10={module:null,learning:null,catalog:null,sid:null,item:null,total:0,done:0,score:0,coach:null};
const CL10_META={
phishing:['🎣 Phishing','Identify suspicious messages, sender tricks, dangerous links and credential requests.',['Lookalike sender/domain','Urgency or fear','Credential, OTP or payment request'],['Verify through official channels','Inspect sender and destination domain','Report suspicious messages']],
investigator:['🔎 AI / OSINT Investigator','Correlate passive URL, DNS/IP, RDAP, TLS, reputation, ML and risk evidence.',['One indicator alone can mislead','Missing evidence is not proof of safety','Correlate independent sources'],['Use passive checks','Record unavailable evidence honestly','Correlate multiple signals']],
xss:['🧩 XSS','Recognize unsafe output handling and browser injection risk.',['Untrusted input in HTML','Unsafe DOM sinks','Missing output encoding'],['Contextual output encoding','Safe DOM APIs','CSP as defense in depth']],
sqli:['🔐 SQL Injection','Recognize unsafe SQL query construction and tainted input.',['String-concatenated SQL','Input changes query structure','Verbose DB errors'],['Parameterized queries','Input validation','Least-privilege DB accounts']],
password:['🔑 Password Security','Recognize weak, reused and low-entropy credentials.',['Short/common passwords','Password reuse','Missing MFA'],['Unique long passphrases','Password manager','Enable MFA']],
malware:['🦠 Malware','Practice safe static triage and defensive containment.',['Unknown executable/script','Suspicious persistence','Unexpected network IOC'],['Hash and inspect safely','Use isolated analysis','Contain affected endpoints']],
virus:['🧬 Virus / Propagation','Understand infection spread and containment.',['Rapid host spread','Shared weak credentials','Unpatched systems'],['Network segmentation','Patch systems','Isolate affected hosts']],
ransomware:['🔒 Ransomware','Recognize encryption activity and incident-response priorities.',['Mass file changes','Ransom note','Backup disruption'],['Isolate systems','Protect offline backups','Preserve evidence']],
social:['🧠 Social Engineering','Detect manipulation using urgency, authority, fear and secrecy.',['Urgency/secrecy','Authority pressure','Verification bypass'],['Verify independently','Never share OTP/passwords','Use approved channels']],
weak:['🛡️ Weak Credentials','Recognize default, reused and predictable credentials.',['Default credentials','Password spraying','Missing lockout/MFA'],['Remove defaults','Enforce MFA','Monitor authentication']],
leakage:['💧 Data Exposure','Recognize unsafe sharing and access-control gaps.',['Public sensitive links','Over-permissive access','Secrets in logs/repos'],['Least privilege','Classify data','Review sharing/DLP']]
};
async function cl10api(url,opt={}){const r=await fetch(url,opt);let d={};try{d=await r.json()}catch(_){ }if(!r.ok)throw new Error(d.detail||d.message||`Request failed (${r.status})`);return d}
function cl10e(v){return typeof esc==='function'?esc(v??''):String(v??'')}
function cl10labs(){const c=CL10.catalog,m=CL10.module;if(Array.isArray(c?.modules?.[m]))return c.modules[m].slice(0,10);if(Array.isArray(c?.modules?.[m]?.labs))return c.modules[m].labs.slice(0,10);if(Array.isArray(c?.labs))return c.labs.filter(x=>(x.module||x.module_id)===m).slice(0,10);return []}
function cl10meta(){return CL10_META[CL10.module]||[CL10.module,'Interactive cybersecurity learning.',[],[]]}
async function cl10room(module){
 CL10.module=module;CL10.sid=null;CL10.item=null;CL10.done=0;CL10.score=0;CL10.coach=null;
 document.getElementById('content').innerHTML='<div class="card"><h2>Loading scenario...</h2></div>';
 try{
  [CL10.learning,CL10.catalog]=await Promise.all([cl10api(`/api/learning/${encodeURIComponent(module)}`),cl10api('/api/labs/catalog')]);
  const m=cl10meta();setTitle?.(m[0],`${m[1]} Scenario, learning material and practical labs are all available in the same room.`);
  await cl10start();
 }catch(e){document.getElementById('content').innerHTML=`<div class="clue bad"><b>Unable to load room.</b><br>${cl10e(e.message)}</div>`}
}
async function cl10start(){
 try{
  const d=await cl10api('/api/learning/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({module:CL10.module})});
  CL10.sid=d.session_id||d.id;CL10.item=d.current||d.item||d.current_item;CL10.total=Number(d.total||d.learning_count||0);CL10.done=0;CL10.score=0;CL10.coach=null;cl10render();
 }catch(e){document.getElementById('content').innerHTML=`<div class="clue bad">${cl10e(e.message)}</div>`}
}
function cl10coach(){
 if(!CL10.coach)return `<div class="cl10-coach-wait"><b>🤖 AI Coach</b><p>Choose your answer. The backend will validate it and show explanation, indicators and a defensive suggestion.</p></div>`;
 const c=CL10.coach,a=c.ai||{},inds=a.risk_indicators||a.indicators||[];
 return `<div class="ai-coach-panel"><div class="ai-coach-head"><h3>🤖 AI Coach</h3><span class="ai-coach-badge">${c.correct?'✓ Correct':'✗ Review Again'}</span></div><p>${cl10e(a.summary||a.explanation||c.result||'Review the evidence carefully.')}</p>${inds.length?`<div class="ai-coach-indicators">${inds.map(x=>`<div>• ${cl10e(x)}</div>`).join('')}</div>`:''}<div class="cl10-suggestion"><b>Suggestion</b><br>${cl10e(a.suggestion||a.recommendation||'Verify suspicious activity through a trusted channel and correlate available evidence.')}</div><button class="btn" onclick="cl10next()">${c.completed?'Start scenarios again':'Next Scenario →'}</button></div>`;
}
function cl10scenario(){
 const i=CL10.item||{},pct=CL10.total?Math.round(CL10.done/CL10.total*100):0,choices=Array.isArray(i.choices)?i.choices:[];
 return `<section class="card cl10-scenario" id="cl10Scenario"><div class="cl10-head"><div><span class="badge">LEARNING SCENARIO ${String(i.number||CL10.done+1).padStart(2,'0')}</span><h2>${cl10e(i.title||i.topic||'Interactive Security Scenario')}</h2></div><div class="cl10-score"><b>${CL10.score}%</b><small>Knowledge Score</small></div></div><p>${cl10e(i.explanation||i.description||'Study the example and make a defensive decision.')}</p><div class="cl10-progress"><span style="width:${pct}%"></span></div><div class="cl10-case"><b>Simulation / Case</b><h3>${cl10e(i.scenario_title||'Review the evidence')}</h3><div class="cl10-evidence">${cl10e(i.scenario||i.prompt||'Scenario unavailable.')}</div><p><b>${cl10e(i.question||'What is your assessment?')}</b></p><div class="learning-actions">${choices.map(x=>`<button class="learning-choice" onclick="cl10answer(${JSON.stringify(String(x)).replace(/"/g,'&quot;')})">${cl10e(x)}</button>`).join('')}</div><div id="cl10Coach">${cl10coach()}</div></div><div class="row cl10-jump"><button class="btn secondary" onclick="cl10scroll('cl10Learn')">↓ Learn</button><button class="btn" onclick="cl10scroll('cl10Labs')">↓ Practical Labs</button><button class="btn secondary" onclick="cl10start()">↻ Restart</button></div></section>`;
}
function cl10learn(){
 const m=cl10meta();
 return `<section id="cl10Learn" class="cl10-section"><div class="cl10-title"><div><span class="badge">LEARN</span><h2>Learn ${cl10e(m[0].replace(/^[^ ]+ /,''))}</h2><p class="muted">Learning stays available while practical labs remain unlocked.</p></div><button class="btn secondary" onclick="cl10scroll('cl10Scenario')">↑ Scenario</button></div><div class="cl10-learn-grid"><div class="card"><h3>📘 Concept</h3><p>${cl10e(m[1])}</p></div><div class="card"><h3>⚠️ Warning Signs</h3><ul>${m[2].map(x=>`<li>${cl10e(x)}</li>`).join('')}</ul></div><div class="card"><h3>🛡️ Prevention Tips</h3><ul>${m[3].map(x=>`<li>${cl10e(x)}</li>`).join('')}</ul></div><div class="card"><h3>🤖 AI Coach & Suggestions</h3><p>Answer the scenario above to get backend-validated feedback, evidence indicators and a defensive recommendation.</p></div></div></section>`;
}
function cl10labsection(){
 const labs=cl10labs();
 return `<section id="cl10Labs" class="cl10-section"><div class="cl10-title"><div><span class="badge">PRACTICAL PERFORMANCE</span><h2>10 Hands-on Practical Labs</h2><p class="muted">Start any practical whenever you want — completing all learning scenarios is not required.</p></div><button class="btn secondary" onclick="cl10scroll('cl10Scenario')">↑ Scenario</button></div><div class="practical-lab-grid">${labs.map((l,n)=>`<article class="practical-lab-card"><div class="cl10-head"><span class="lab-number">LAB ${String(n+1).padStart(2,'0')}</span><span class="pill">${cl10e(l.difficulty||'Practical')}</span></div><h3>${cl10e(l.title||l.name||`Lab ${n+1}`)}</h3><p>${cl10e(l.description||l.objective||'Hands-on defensive investigation in the isolated CyberBox.')}</p><div class="cl10-tags"><span>CyberBox</span><span>Tasks</span><span>AI Hint</span><span>Walkthrough</span><span>Flag</span></div><button class="btn" onclick="cl10lab('${cl10e(l.lab_id||l.id||'')}')">Start Practical →</button></article>`).join('')||'<div class="card">No labs returned by backend.</div>'}</div></section>`;
}
function cl10osint(){
 if(CL10.module!=='investigator')return '';
 return `<section class="cl10-section"><div class="real-investigator"><span class="badge">REAL PASSIVE INVESTIGATOR</span><h2>🔎 Investigate a Suspicious URL</h2><p class="muted">Separate from simulated labs: real passive URL, DNS/IP, RDAP, TLS, threat-intelligence, ML, risk and AI analysis.</p><div class="investigator-input-row"><input id="cl10Url" class="input" type="url" placeholder="https://suspicious-example.com/login"><button class="btn" onclick="cl10investigate()">Investigate</button></div><div id="cl10Results"></div></div></section>`;
}
function cl10render(){document.getElementById('content').innerHTML=`<div class="cl10-room">${cl10scenario()}${cl10learn()}${cl10labsection()}${cl10osint()}</div>`}
window.cl10scroll=id=>document.getElementById(id)?.scrollIntoView({behavior:'smooth',block:'start'});
window.cl10answer=async choice=>{
 document.querySelectorAll('.learning-choice').forEach(b=>b.disabled=true);
 try{
  const d=await cl10api('/api/learning/answer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:CL10.sid,item_id:CL10.item?.id,choice})});
  const p=d.progress||{},a=d.ai_coach||{};CL10.done=Number(p.completed_count??a.completed_count??d.answered??CL10.done+1);CL10.total=Number(p.total??a.total??CL10.total);CL10.score=Number(p.score??a.score??d.score??CL10.score);CL10.coach={correct:d.correct===true,result:d.result,ai:a,completed:Boolean(p.completed??a.completed??d.completed),next:d.next_item??a.next_item??null};
  document.getElementById('cl10Coach').innerHTML=cl10coach();
 }catch(e){toast?.(e.message);document.querySelectorAll('.learning-choice').forEach(b=>b.disabled=false)}
};
window.cl10next=async()=>{
 if(CL10.coach?.completed)return cl10start();
 if(CL10.coach?.next){CL10.item=CL10.coach.next;CL10.coach=null;cl10render();window.scrollTo({top:0,behavior:'smooth'});return}
 try{const p=await cl10api(`/api/learning/${encodeURIComponent(CL10.sid)}/progress`);if(p.current||p.next_item){CL10.item=p.current||p.next_item;CL10.coach=null;cl10render()}else await cl10start()}catch(_){await cl10start()}
};
window.cl10lab=id=>{if(typeof v8StartLab==='function')return v8StartLab(id);if(typeof v7OpenLab==='function')return v7OpenLab(id);toast?.('Lab runtime unavailable.')};
window.cl10investigate=async()=>{
 const url=document.getElementById('cl10Url')?.value?.trim(),box=document.getElementById('cl10Results');if(!url)return toast?.('Enter a suspicious URL first.');
 if(box?.dataset.cyberlabBusy==='true')return;
 if(box)box.dataset.cyberlabBusy='true';
 box.innerHTML='<div class="card">Running real passive investigation...</div>';
 try{
  const d=await cyberLabFetchAnalysis(url,{});
  const b=(t,v)=>`<div class="investigator-result-card"><h3>${t}</h3><pre>${cl10e(typeof v==='string'?v:JSON.stringify(v??'Unavailable',null,2))}</pre></div>`;
  box.innerHTML=`<div class="investigator-result-grid">${b('🔗 URL Analysis',d.url_analysis||d.url)}${b('🌐 DNS / IP',d.osint)}${b('🌍 Domain / RDAP',d.domain)}${b('🔐 SSL / TLS',d.ssl)}${b('🛡️ Threat Intelligence',d.threat_intelligence||'Unavailable / Not configured / No existing report')}${b('🤖 ML Prediction',d.machine_learning)}${b('📊 Risk Correlation',d.risk)}${b('🧠 AI Explanation',d.ai_analysis)}</div>`;
 }catch(e){box.innerHTML=`<div class="clue bad">${cl10e(e.message)}</div>`}
 finally{if(box)box.dataset.cyberlabBusy='false'}
};
(function(){if(document.getElementById('cl10style'))return;const s=document.createElement('style');s.id='cl10style';s.textContent=`
.cl10-room{display:grid;gap:24px}.cl10-scenario,.cl10-section{scroll-margin-top:18px}.cl10-head,.cl10-title{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.cl10-score b{display:block;font-size:1.5rem}.cl10-score small{opacity:.65}.cl10-progress{height:6px;background:rgba(127,127,127,.18);border-radius:99px;overflow:hidden;margin:14px 0}.cl10-progress span{display:block;height:100%;background:var(--accent)}.cl10-case{padding:18px;border:1px solid rgba(127,127,127,.25);border-radius:12px}.cl10-evidence{white-space:pre-wrap;padding:14px;margin:12px 0;background:rgba(127,127,127,.05);border:1px solid rgba(127,127,127,.2);border-radius:10px}.cl10-coach-wait{margin-top:14px;padding:14px;border:1px dashed rgba(127,127,127,.3);border-radius:10px}.cl10-suggestion{padding:12px;margin:12px 0;background:rgba(80,120,255,.1);border-radius:10px}.cl10-jump{margin-top:15px}.cl10-learn-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.practical-lab-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}.practical-lab-card{display:flex;flex-direction:column;gap:10px;padding:18px;border:1px solid rgba(127,127,127,.22);border-radius:12px;background:var(--card,#111827)}.practical-lab-card .btn{margin-top:auto}.cl10-tags{display:flex;gap:6px;flex-wrap:wrap}.cl10-tags span{font-size:.72rem;padding:5px 8px;border:1px solid rgba(127,127,127,.22);border-radius:99px}.investigator-result-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;margin-top:14px}.investigator-result-card{padding:14px;border:1px solid rgba(127,127,127,.22);border-radius:10px;overflow:auto}.investigator-result-card pre{white-space:pre-wrap;font-size:.78rem}.investigator-input-row{display:flex;gap:10px;flex-wrap:wrap}.investigator-input-row input{flex:1;min-width:260px}@media(max-width:720px){.cl10-learn-grid{grid-template-columns:1fr}.investigator-result-grid{grid-template-columns:1fr}}
`;document.head.appendChild(s)})();
window.addEventListener('DOMContentLoaded',()=>{if(typeof renderers!=='undefined')CL10_MODULES.forEach(m=>renderers[m]=()=>cl10room(m))});
if(typeof renderers!=='undefined')CL10_MODULES.forEach(m=>renderers[m]=()=>cl10room(m));

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 11.0
Description: Module-wise AI-powered simulator UX.
Each training room has a simulator suited to its security topic,
AI Coach, learning material, warning/prevention guidance and
10 practical labs accessible at any time. The AI/OSINT room
retains the real passive /api/analyze investigator.
============================================================ */
const M11_IDS=['phishing','investigator','xss','sqli','password','malware','virus','ransomware','social','weak','leakage'];
const M11_INFO={
phishing:{icon:'🎣',title:'Phishing AI Simulator',desc:'Identify suspicious emails and explain the red flags.',risk:'HIGH RISK',warn:['Lookalike sender/domain','Urgency, fear or secrecy','Credential, OTP or payment requests'],prevent:['Verify through an official channel','Inspect sender and destination domain','Report suspicious messages']},
investigator:{icon:'🔎',title:'AI / OSINT Investigator',desc:'Learn evidence correlation, then perform real passive URL investigation.',risk:'ANALYSIS',warn:['A single indicator can mislead','Missing evidence is not proof of safety','New/lookalike domains need context'],prevent:['Correlate independent evidence','Use passive investigation','Record unavailable sources honestly']},
xss:{icon:'🧩',title:'XSS AI Simulator',desc:'Compare unsafe interpretation with safe contextual output handling.',risk:'HIGH RISK',warn:['Untrusted data reaches HTML','Unsafe DOM sinks','Missing contextual encoding'],prevent:['Contextual output encoding','Prefer safe DOM APIs','Use CSP as defense in depth']},
sqli:{icon:'🔐',title:'SQL Injection AI Simulator',desc:'Explore safe mock query construction without a real database.',risk:'CRITICAL',warn:['Concatenated user input','Input changes query structure','Verbose database errors'],prevent:['Parameterized queries','Validate input','Least-privilege DB accounts']},
password:{icon:'🔑',title:'Password Strength AI Lab',desc:'Estimate strength locally and receive adaptive defensive suggestions.',risk:'MEDIUM RISK',warn:['Short/common passwords','Personal information','Password reuse'],prevent:['Use long unique passphrases','Use a password manager','Enable MFA']},
malware:{icon:'🦠',title:'Malware Triage AI Simulator',desc:'Perform safe static triage on fictional artifacts.',risk:'HIGH RISK',warn:['Unknown executable/script','Suspicious persistence indicators','Unexpected network IOC'],prevent:['Hash and inspect safely','Use isolated analysis','Contain affected endpoints']},
virus:{icon:'🧬',title:'Propagation AI Simulator',desc:'Visualize fictional host propagation and containment decisions.',risk:'HIGH RISK',warn:['Rapid host-to-host spread','Unpatched endpoints','Shared weak credentials'],prevent:['Segment networks','Patch vulnerable systems','Isolate affected hosts']},
ransomware:{icon:'🔒',title:'Ransomware Response AI Simulator',desc:'Prioritize containment, evidence and recovery in a fictional incident.',risk:'CRITICAL',warn:['Mass file changes','Ransom notes','Backup disruption'],prevent:['Isolate affected systems','Protect offline backups','Preserve forensic evidence']},
social:{icon:'🧠',title:'Social Engineering AI Simulator',desc:'Practice decisions against urgency, authority and trust manipulation.',risk:'HIGH RISK',warn:['Urgency and secrecy','Authority pressure','Requests to bypass verification'],prevent:['Verify independently','Never share OTP/passwords','Use approved channels']},
weak:{icon:'🛡️',title:'Weak Credentials AI Simulator',desc:'Evaluate authentication policy and defensive controls.',risk:'HIGH RISK',warn:['Default credentials','Password reuse','No MFA or lockout'],prevent:['Remove default credentials','Require MFA','Monitor authentication anomalies']},
leakage:{icon:'💧',title:'Data Exposure AI Simulator',desc:'Toggle controls and see a dynamic exposure score with AI guidance.',risk:'HIGH RISK',warn:['Public sensitive links','Over-permissive access','Secrets in repositories/logs'],prevent:['Apply least privilege','Encrypt/classify sensitive data','Review sharing and DLP controls']}
};
const M11={module:null,catalog:null,coach:{}};
function m11esc(v){return typeof esc==='function'?esc(v??''):String(v??'')}
async function m11api(u,o={}){const r=await fetch(u,o);let d={};try{d=await r.json()}catch(_){ }if(!r.ok)throw new Error(d.detail||d.message||`Request failed (${r.status})`);return d}
function m11Coach(text='Interact with the simulator. AI Coach will explain the result and recommend the next defensive action.',tone=''){
 return `<div class="m11-coach ${tone}"><h3>🤖 AI Coach</h3><p>${m11esc(text)}</p></div>`;
}
function m11Common(){
 const x=M11_INFO[M11.module];
 return `<section class="m11-grid2 m11-section"><div class="card"><h3>⚠️ Warning Signs</h3><ul>${x.warn.map(v=>`<li>${m11esc(v)}</li>`).join('')}</ul></div><div class="card"><h3>🛡️ Prevention Tips</h3><ul>${x.prevent.map(v=>`<li>${m11esc(v)}</li>`).join('')}</ul></div></section>`;
}
function m11Labs(){
 const c=M11.catalog,m=M11.module;
 let a=[];
 if(Array.isArray(c?.modules?.[m]))a=c.modules[m];
 else if(Array.isArray(c?.modules?.[m]?.labs))a=c.modules[m].labs;
 else if(Array.isArray(c?.labs))a=c.labs.filter(v=>(v.module||v.module_id)===m);
 a=a.slice(0,10);
 return `<section id="m11Labs" class="m11-section"><div class="m11-sectionhead"><div><span class="badge">PRACTICAL PERFORMANCE</span><h2>10 Practical Labs</h2><p class="muted">Labs are available anytime. Learning completion is not required to start a practical.</p></div></div><div class="m11-labs">${a.map((l,i)=>`<article class="card m11-lab"><div class="row"><span class="badge">LAB ${String(i+1).padStart(2,'0')}</span><span class="pill">${m11esc(l.difficulty||'Practical')}</span></div><h3>${m11esc(l.title||l.name||`Practical Lab ${i+1}`)}</h3><p>${m11esc(l.description||l.objective||'Hands-on defensive exercise in the isolated CyberBox.')}</p><div class="m11-tags"><span>CyberBox</span><span>Tasks</span><span>AI Hint</span><span>Walkthrough</span><span>Flag</span></div><button class="btn" onclick="m11StartLab('${m11esc(l.lab_id||l.id||'')}')">Start Practical →</button></article>`).join('')||'<div class="card">Backend did not return labs.</div>'}</div></section>`;
}
window.m11StartLab=id=>{if(typeof v8StartLab==='function')return v8StartLab(id);if(typeof v7OpenLab==='function')return v7OpenLab(id);toast?.('Lab runtime is not available.')};
function m11Shell(sim){
 const x=M11_INFO[M11.module];
 setTitle?.(x.title,x.desc);
 document.getElementById('content').innerHTML=`<div class="m11-room"><div class="m11-hero"><div><h2>${x.icon} ${x.title}</h2><p>${x.desc}</p></div><span class="badge">${x.risk}</span></div>${sim}${m11Common()}${m11Labs()}</div>`;
}
function m11Phishing(){
 const e=emails[S.phishIndex];
 return `<section class="card m11-section"><h3>Simulation: Is this email Safe or Phishing?</h3><div class="m11-mail"><small>From: ${m11esc(e.from)}</small><h4>${m11esc(e.sub)}</h4><p>${m11esc(e.body)}</p><p><b>Link:</b> ${m11esc(e.link)}</p></div><div class="row"><button class="btn" onclick="m11Phish(false)">Mark as Safe</button><button class="btn danger" onclick="m11Phish(true)">Mark as Phishing</button><button class="btn secondary" onclick="m11NextPhish()">Next Email →</button></div><div id="m11Coach">${m11Coach()}</div><hr><h3>🔎 Annotated Walkthrough</h3><div class="clue" id="m11Walk">${m11esc(clues[S.walk])}</div><div class="row"><button class="btn secondary" onclick="m11Walk(-1)">← Previous</button><button class="btn" onclick="m11Walk(1)">Next clue →</button></div></section>`;
}
window.m11Phish=c=>{const e=emails[S.phishIndex],ok=c===e.phish;document.getElementById('m11Coach').innerHTML=m11Coach(`${ok?'Correct.':'Review this one.'} ${e.why} Suggestion: verify suspicious requests independently before clicking, signing in or sharing sensitive data.`,ok?'good':'bad')};
window.m11NextPhish=()=>{S.phishIndex=(S.phishIndex+1)%emails.length;m11Open('phishing')};
window.m11Walk=d=>{S.walk=(S.walk+d+clues.length)%clues.length;document.getElementById('m11Walk').textContent=clues[S.walk]};
function m11Xss(){
 return `<section class="card m11-section"><h3>Safe XSS Context Simulator</h3><p class="muted">The sample is displayed as text; user-provided JavaScript is never executed.</p><input id="m11Xss" class="input" value='<b>Hello</b> <script>alert("demo")</script>' oninput="m11XssUpdate()"><div class="m11-grid2"><div><h4>Potentially unsafe source</h4><pre id="m11XssRaw" class="code"></pre></div><div><h4>Safely rendered text</h4><pre id="m11XssSafe" class="code"></pre></div></div><div id="m11Coach">${m11Coach()}</div><button class="btn" onclick="m11XssExplain()">Ask AI Coach</button></section>`;
}
window.m11XssUpdate=()=>{const v=document.getElementById('m11Xss').value;document.getElementById('m11XssRaw').textContent=`Untrusted input:\n${v}`;document.getElementById('m11XssSafe').textContent=v};
window.m11XssExplain=()=>{const v=document.getElementById('m11Xss').value,tag=/<[^>]+>/.test(v);document.getElementById('m11Coach').innerHTML=m11Coach(tag?'Markup-like input detected. In a vulnerable context, untrusted HTML can become dangerous. Use contextual output encoding and safe DOM APIs.':'No markup-like pattern is visible, but all untrusted output still needs context-appropriate handling.','good')};
function m11Sqli(){
 return `<section class="card m11-section"><h3>Mock Login (Isolated Mode)</h3><p class="muted">No real database is queried.</p><div class="m11-form"><input id="m11SqlU" class="input" placeholder="Username (try: admin)"><input id="m11SqlP" class="input" placeholder="Password / test string"><button class="btn" onclick="m11Sql()">Evaluate Input</button></div><pre id="m11Query" class="code">SELECT * FROM users WHERE username=? AND password=?</pre><div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11Sql=()=>{const u=document.getElementById('m11SqlU').value,p=document.getElementById('m11SqlP').value,s=/('|\"|--|\bor\b|\bunion\b)/i.test(`${u} ${p}`);document.getElementById('m11Query').textContent='Safe application pattern:\nSELECT * FROM users WHERE username=? AND password=?\nParameters are bound separately.';document.getElementById('m11Coach').innerHTML=m11Coach(s?'Injection-like syntax was detected in the mock input. The defensive fix is parameterized queries rather than concatenating input into SQL.':'No obvious injection-like syntax was detected. Parameterized queries should still be used for all untrusted input.',s?'bad':'good')};
function m11Password(){
 return `<section class="card m11-section"><h3>Test a Sample Password</h3><input id="m11Pw" type="password" class="input" placeholder="Type a sample password (processed only in this browser)" oninput="m11Pw()"><div class="bar"><span id="m11PwBar"></span></div><div class="m11-grid2"><div class="m11-metric"><small>STRENGTH</small><b id="m11PwLevel">—</b></div><div class="m11-metric"><small>ENTROPY (APPROX.)</small><b id="m11PwBits">—</b></div></div><div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11Pw=()=>{const p=document.getElementById('m11Pw').value;let pool=0;if(/[a-z]/.test(p))pool+=26;if(/[A-Z]/.test(p))pool+=26;if(/\d/.test(p))pool+=10;if(/[^A-Za-z0-9]/.test(p))pool+=32;const bits=p.length&&pool?Math.round(p.length*Math.log2(pool)):0,score=Math.min(100,bits),level=score>=80?'Strong':score>=60?'Good':score>=40?'Fair':score>=25?'Weak':'Very Weak';document.getElementById('m11PwBar').style.width=`${score}%`;document.getElementById('m11PwLevel').textContent=level;document.getElementById('m11PwBits').textContent=`${bits} bits`;const tips=[];if(p.length<14)tips.push('increase length to 14+ characters');if(!/[A-Z]/.test(p)||!/[a-z]/.test(p)||!/\d/.test(p))tips.push('use a longer diverse passphrase');tips.push('keep it unique and enable MFA');document.getElementById('m11Coach').innerHTML=m11Coach(`Estimated level: ${level}. ${tips.join('; ')}. Entropy is only an approximation and is not a guarantee of resistance to guessing.`)};
function m11Malware(){
 return `<section class="card m11-section"><h3>Static Malware Triage</h3><div class="row"><button class="btn" onclick="m11Mal('hash')">Calculate Demo Hash</button><button class="btn secondary" onclick="m11Mal('strings')">Inspect Strings</button><button class="btn secondary" onclick="m11Mal('ioc')">Extract IOCs</button><button class="btn secondary" onclick="m11Mal('contain')">Contain Host</button></div><pre id="m11Term" class="terminal">analyst@cyberlab:~$ Safe fictional sample loaded.</pre><div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11Mal=a=>{const d={hash:['SHA-256: 8f3d...demo-only','A cryptographic hash helps identify and correlate a sample; a hash alone does not prove maliciousness.'],strings:['Strings: updater.exe | RunKey | api.demo.invalid','Suspicious strings are leads. Correlate them with metadata, behavior and reputation before reaching a verdict.'],ioc:['IOC: api.demo.invalid | 10.10.20.25 (private lab range)','IOCs should be preserved as evidence and correlated across telemetry.'],contain:['Action: fictional endpoint isolated','Containment limits spread while preserving evidence for investigation.']}[a];document.getElementById('m11Term').textContent=`analyst@cyberlab:~$ ${d[0]}`;document.getElementById('m11Coach').innerHTML=m11Coach(d[1])};
function m11Virus(){
 return `<section class="card m11-section"><h3>Fictional Network Propagation</h3><div id="m11Nodes" class="m11-nodes">${[1,2,3,4,5,6,7,8].map((n,i)=>`<span class="${i===0?'infected':''}">HOST-${n}</span>`).join('')}</div><div class="row"><button class="btn danger" onclick="m11Spread()">Simulate Next Step</button><button class="btn" onclick="m11Contain()">Isolate Infected Hosts</button></div><div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11Spread=()=>{const ns=[...document.querySelectorAll('#m11Nodes span')],i=ns.filter(x=>x.classList.contains('infected')).length;if(ns[i])ns[i].classList.add('infected');document.getElementById('m11Coach').innerHTML=m11Coach('The fictional infection reached another host. Segmentation, patching and rapid isolation reduce propagation opportunities.','bad')};
window.m11Contain=()=>{document.querySelectorAll('#m11Nodes .infected').forEach(x=>x.classList.add('isolated'));document.getElementById('m11Coach').innerHTML=m11Coach('Affected hosts are marked isolated. In a real incident, preserve evidence and follow the organization’s incident-response process.','good')};
function m11Ransom(){
 const actions=['Disconnect affected endpoint','Delete evidence','Verify backup status','Preserve logs','Pay immediately'];
 return `<section class="card m11-section"><h3>Incident Response Decision Simulator</h3><div class="m11-case"><b>Alert:</b> Rapid file-renaming activity, ransom note detected, backup service stopped on a fictional workstation.</div><p>Choose the best first defensive action:</p>${actions.map((x,i)=>`<button class="learning-choice" onclick="m11RansomPick(${i})">${x}</button>`).join('')}<div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11RansomPick=i=>{const ok=i===0;document.getElementById('m11Coach').innerHTML=m11Coach(ok?'Good first action: isolate the affected endpoint to limit further impact, then preserve evidence and assess backups.':'That is not the preferred first action. Prioritize containment of the affected endpoint, preserve evidence, and follow the incident-response plan.',ok?'good':'bad')};
function m11Social(){
 const q=socialScenarios[S.social%socialScenarios.length];
 return `<section class="card m11-section"><h3>Conversation / Decision Scenario</h3><div class="m11-case">${m11esc(q[0])}</div><button class="learning-choice" onclick="m11SocialPick(true)">${m11esc(q[1])}</button><button class="learning-choice" onclick="m11SocialPick(false)">${m11esc(q[2])}</button><div id="m11Coach">${m11Coach()}</div><button class="btn secondary" onclick="m11SocialNext()">Next Scenario →</button></section>`;
}
window.m11SocialPick=ok=>document.getElementById('m11Coach').innerHTML=m11Coach(ok?'Correct. Independent verification prevents manipulation from bypassing normal controls.':'Risky choice. Stop, verify the identity/request through a trusted channel, and do not bypass normal controls.',ok?'good':'bad');
window.m11SocialNext=()=>{S.social=(S.social+1)%socialScenarios.length;m11Open('social')};
function m11Weak(){
 return `<section class="card m11-section"><h3>Authentication Policy Simulator</h3><label><input id="w1" type="checkbox" onchange="m11WeakScore()"> MFA required</label><label><input id="w2" type="checkbox" onchange="m11WeakScore()"> Default passwords removed</label><label><input id="w3" type="checkbox" onchange="m11WeakScore()"> Rate limiting / lockout enabled</label><label><input id="w4" type="checkbox" onchange="m11WeakScore()"> Password reuse blocked</label><div class="bar"><span id="m11WeakBar"></span></div><h3 id="m11WeakRisk">Risk: Critical</h3><div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11WeakScore=()=>{const n=[1,2,3,4].filter(i=>document.getElementById(`w${i}`).checked).length,r=100-n*22,l=r<=20?'Low':r<=45?'Medium':r<=70?'High':'Critical';document.getElementById('m11WeakBar').style.width=`${100-r}%`;document.getElementById('m11WeakRisk').textContent=`Residual Risk: ${l} (${r}%)`;document.getElementById('m11Coach').innerHTML=m11Coach(`${n}/4 defensive controls enabled. Strong authentication is layered: unique credentials, MFA, default-password removal and abuse monitoring work together.`)};
function m11Leak(){
 const a=['Sensitive data encrypted at rest','Least-privilege access controls','Cloud storage private','Logs/backups protected','Security awareness training','DLP controls enabled'];
 return `<section class="card m11-section"><h3>Leakage Risk Estimator</h3><p class="muted">Toggle controls and see the defensive exposure estimate change.</p>${a.map((x,i)=>`<label><input id="l${i}" type="checkbox" onchange="m11LeakScore()"> ${x}</label>`).join('')}<div class="bar"><span id="m11LeakBar"></span></div><h3 id="m11LeakRisk">Risk: Critical (100%)</h3><div id="m11Coach">${m11Coach()}</div></section>`;
}
window.m11LeakScore=()=>{const n=[0,1,2,3,4,5].filter(i=>document.getElementById(`l${i}`).checked).length,r=Math.round(100-(n/6*85)),l=r<=25?'Low':r<=50?'Medium':r<=75?'High':'Critical';document.getElementById('m11LeakBar').style.width=`${100-r}%`;document.getElementById('m11LeakRisk').textContent=`Risk: ${l} (${r}%)`;document.getElementById('m11Coach').innerHTML=m11Coach(`${n}/6 controls enabled. The estimate is educational; reduce exposure with least privilege, encryption, private storage, protected backups and data-loss controls.`)};
function m11Investigator(){
 return `<section class="card m11-section"><h3>Real Passive URL Investigator</h3><p class="muted">This is the real investigator from your project — URL structure, DNS/IP OSINT, RDAP, TLS, existing threat-intelligence evidence, ML, risk correlation and AI explanation.</p><form id="m11UrlForm" class="row"><input id="m11Url" class="input" style="flex:1;min-width:260px" placeholder="https://example.com/login" required><label class="muted" style="display:flex;align-items:center;gap:8px"><input id="m11ExternalConsent" type="checkbox"> Allow passive external enrichment</label><button class="btn">Analyze URL</button></form><p class="muted">External enrichment is disabled unless you explicitly allow it. The trained ML prediction can still run from URL features. Private, loopback and reserved destinations are rejected.</p><div id="m11Analysis"></div></section>`;
}
async function m11Analyze(e){e.preventDefault();cyberLabLockAnalysisSubmit(e,true);const u=document.getElementById('m11Url').value.trim(),consent=document.getElementById('m11ExternalConsent').checked,b=document.getElementById('m11Analysis');b.innerHTML='<div class="clue">Running passive investigation...</div>';try{const d=await cyberLabFetchAnalysis(u,{external_enrichment_consent:consent});const card=(t,v)=>`<div class="card"><h3>${t}</h3><pre class="m11-json">${m11esc(typeof v==='string'?v:JSON.stringify(v??'Unavailable',null,2))}</pre></div>`;b.innerHTML=`<div class="m11-results">${card('🔗 URL Analysis',d.url_analysis||d.url)}${card('🌐 DNS / IP OSINT',d.osint)}${card('🌍 Domain / RDAP',d.domain)}${card('🔐 SSL / TLS',d.ssl)}${card('🛡️ Threat Intelligence',d.threat_intelligence||'Unavailable / Not configured / No existing report')}${card('🤖 ML Prediction',d.machine_learning)}${card('📊 Risk Correlation',d.risk)}${card('🧠 AI Explanation',d.ai_analysis)}${card('⚠️ Model Limitation','The model output is triage evidence, not proof of malicious intent. Known reserved domains such as example.com and example.org require analyst review because they may receive a false-positive model result.')}</div>`}catch(x){b.innerHTML=`<div class="clue bad">${m11esc(x.message)}</div>`}finally{cyberLabLockAnalysisSubmit(e,false)}}
function m11Generic(){return `<section class="card m11-section"><h3>Interactive Defensive Scenario</h3><p>Review the module-specific warning signs and choose a defensive action in the practical labs below.</p>${m11Coach()}</section>`}
async function m11Open(module){
 M11.module=module;
 try{M11.catalog=await m11api('/api/labs/catalog')}catch(_){M11.catalog={}}
 let sim={phishing:m11Phishing,xss:m11Xss,sqli:m11Sqli,password:m11Password,malware:m11Malware,virus:m11Virus,ransomware:m11Ransom,social:m11Social,weak:m11Weak,leakage:m11Leak,investigator:m11Investigator}[module]?.()||m11Generic();
 m11Shell(sim);
 if(module==='xss')m11XssUpdate();
 if(module==='investigator'){const f=document.getElementById('m11UrlForm');if(f)f.onsubmit=m11Analyze}
}
(function(){
 if(!document.getElementById('m11Css')){const s=document.createElement('style');s.id='m11Css';s.textContent=`
.m11-room{display:grid;gap:18px}.m11-hero,.m11-sectionhead{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap}.m11-hero{padding:4px 2px}.m11-hero h2{margin:0 0 5px}.m11-section{scroll-margin-top:18px}.m11-grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.m11-mail,.m11-case{padding:16px;border:1px solid var(--border,#293750);border-radius:10px;background:rgba(127,127,127,.04);margin:12px 0}.m11-coach{margin-top:14px;padding:14px;border-left:3px solid var(--accent,#4f8cff);background:rgba(79,140,255,.08);border-radius:8px}.m11-coach.good{border-left-color:#2dd4a3}.m11-coach.bad{border-left-color:#ff4f78}.m11-coach h3{margin-top:0}.m11-form{display:grid;gap:10px;max-width:520px}.m11-metric{padding:16px;border:1px solid var(--border,#293750);border-radius:10px}.m11-metric b{display:block;font-size:1.35rem;margin-top:7px}.m11-nodes{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:15px 0}.m11-nodes span{padding:16px;text-align:center;border:1px solid var(--border,#293750);border-radius:10px}.m11-nodes .infected{border-color:#ff4f78}.m11-nodes .isolated{outline:2px solid #f5b942}.m11-labs{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}.m11-lab{display:flex;flex-direction:column;gap:10px}.m11-lab .btn{margin-top:auto}.m11-tags{display:flex;gap:5px;flex-wrap:wrap}.m11-tags span{font-size:.72rem;padding:4px 7px;border:1px solid var(--border,#293750);border-radius:99px}.m11-results{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;margin-top:14px}.m11-json{white-space:pre-wrap;overflow:auto;font-size:.78rem}.m11-room label{display:block;margin:9px 0}.learning-choice{display:block;width:100%;text-align:left;margin:7px 0;padding:11px;border:1px solid var(--border,#293750);border-radius:8px;background:transparent;color:inherit;cursor:pointer}@media(max-width:760px){.m11-grid2,.m11-results{grid-template-columns:1fr}.m11-nodes{grid-template-columns:repeat(2,1fr)}}
`;document.head.appendChild(s)}
 const apply=()=>{if(typeof renderers!=='undefined')M11_IDS.forEach(m=>renderers[m]=()=>m11Open(m))};
 apply();window.addEventListener('DOMContentLoaded',apply);
})();

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 12.0
Description: Advanced realistic fictional phishing-mail training UI.
============================================================ */
function m12Phishing(){
 const e=emails[S.phishIndex],sig=(e.signals||[]).map(x=>`<li>${m11esc(x)}</li>`).join('');
 return `<section class="card m11-section m12-mailapp"><div class="m12-toolbar"><div><b>Security Training Inbox</b><span class="muted"> • ${m11esc(e.id)}</span></div><div class="row"><button class="btn secondary" onclick="m12ToggleHeaders()">View Headers</button><button class="btn secondary" onclick="m12InspectLink()">Inspect Link</button></div></div><div class="m12-subject"><h2>${m11esc(e.sub)}</h2><span class="badge">${m11esc(e.cat)}</span></div><div class="m12-sender"><div class="m12-avatar">${m11esc((e.displayFrom||'M')[0])}</div><div><b>${m11esc(e.displayFrom)}</b><div class="muted">${m11esc(e.from)}</div><div class="muted">to ${m11esc(e.to)} • ${m11esc(e.received)}</div></div></div><div id="m12Headers" class="m12-headers hidden"><div><b>From:</b> ${m11esc(e.from)}</div><div><b>Reply-To:</b> ${m11esc(e.replyTo)}</div><div><b>Authentication:</b> ${m11esc(e.auth)}</div><div><b>Attachment:</b> ${m11esc(e.attachment)}</div></div><div class="m12-body">${e.body}</div><div class="m12-linkbox"><small>Link destination / training evidence</small><code>${m11esc(e.link)}</code></div><div class="row m12-actions"><button class="btn" onclick="m12Judge(false)">Mark Safe</button><button class="btn danger" onclick="m12Judge(true)">Report Phishing</button><button class="btn secondary" onclick="m11NextPhish()">Next Email →</button></div><div id="m11Coach">${m11Coach('Inspect sender identity, Reply-To, destination, authentication, requested action and context before deciding.')}</div><div id="m12Evidence" class="m12-evidence hidden"><h3>🔬 Evidence Breakdown</h3><ul>${sig}</ul><p><b>Analyst conclusion:</b> ${m11esc(e.why)}</p></div></section><section class="m11-grid2 m11-section"><div class="card"><h3>Advanced Phishing Analysis</h3><p>Correlate identity, intent, destination, authentication, attachments and social-engineering pressure. SPF/DKIM/DMARC passing does not automatically make a message trustworthy.</p></div><div class="card"><h3>Safe Analyst Workflow</h3><p>Do not open suspicious links. Inspect the destination, verify through a trusted channel, navigate to official services independently, and report suspicious messages.</p><button class="btn" onclick="show('investigator')">Open Real URL Investigator →</button></div></section>`;
}
window.m12ToggleHeaders=()=>document.getElementById('m12Headers')?.classList.toggle('hidden');
window.m12InspectLink=()=>{const e=emails[S.phishIndex],b=document.getElementById('m12Evidence');if(b)b.classList.remove('hidden');document.getElementById('m11Coach').innerHTML=m11Coach(`Destination observed: ${e.link}. Compare the registrable domain with the organization being claimed. HTTPS alone is not proof of trust.`)};
window.m12Judge=choice=>{const e=emails[S.phishIndex],ok=choice===e.phish,b=document.getElementById('m12Evidence');if(b)b.classList.remove('hidden');document.getElementById('m11Coach').innerHTML=m11Coach(`${ok?'Correct assessment.':'Re-check the evidence.'} ${e.why} ${e.phish?'Recommended action: do not interact; verify independently and report it.':'This training example follows safer communication patterns, though unexpected context should still be verified.'}`,ok?'good':'bad')};
(function(){const s=document.createElement('style');s.textContent=`.m12-mailapp{padding:0;overflow:hidden}.m12-toolbar{padding:12px 18px;border-bottom:1px solid var(--border,#293750);display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap}.m12-subject{padding:22px 22px 8px;display:flex;justify-content:space-between;gap:12px}.m12-subject h2{margin:0;font-size:1.35rem}.m12-sender{display:flex;gap:12px;padding:10px 22px 18px;align-items:center}.m12-avatar{width:42px;height:42px;border-radius:50%;display:grid;place-items:center;background:rgba(79,140,255,.14);font-weight:800}.m12-headers{margin:0 22px 12px;padding:13px;border:1px solid var(--border,#293750);border-radius:9px;font-family:monospace;font-size:.8rem;line-height:1.65}.m12-body{padding:22px;min-height:230px;border-top:1px solid var(--border,#293750);line-height:1.65;background:rgba(127,127,127,.025)}.m12-body .mail-cta{display:inline-block;padding:10px 16px;border-radius:6px;background:#2563eb;color:#fff;font-weight:700}.m12-linkbox{margin:14px 22px;padding:12px;border:1px dashed var(--border,#293750);border-radius:8px}.m12-linkbox small,.m12-linkbox code{display:block}.m12-linkbox code{margin-top:6px;overflow-wrap:anywhere}.m12-actions{padding:8px 22px 18px}.m12-mailapp .m11-coach,.m12-evidence{margin:0 22px 20px}.m12-evidence{padding:14px;border:1px solid var(--border,#293750);border-radius:9px}.qr-demo{width:115px;height:115px;border:7px solid #111;background:#fff;color:#111;display:grid;place-items:center;font-size:64px;font-weight:900}.qr-demo small{font-size:8px;position:absolute;margin-top:92px}.hidden{display:none!important}@media(max-width:700px){.m12-subject{display:block}.m12-body{padding:17px}}`;document.head.appendChild(s);const apply=()=>{if(typeof renderers!=='undefined')renderers.phishing=()=>{M11.module='phishing';m11api('/api/labs/catalog').then(c=>{M11.catalog=c;m11Shell(m12Phishing())}).catch(()=>{M11.catalog={};m11Shell(m12Phishing())})}};apply();window.addEventListener('DOMContentLoaded',apply)})();

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 13.0 Professional AI Module Demos
Description: Preserves the existing project and adds richer realistic phishing
training emails, advanced module-wise defensive demos, AI Coach context and
professional practical-lab cards. Existing real /api/analyze OSINT remains unchanged.
============================================================ */
const M13_DEMO={
phishing:{label:'Email Threat Triage',summary:'Analyze a realistic inbox message using sender identity, authentication, destination, attachment and social-engineering context.',metrics:['Sender & Reply-To','SPF / DKIM / DMARC','URL / Attachment','AI Coach']},
investigator:{label:'Passive Threat Investigation',summary:'Correlate URL structure, DNS/IP, RDAP, TLS, existing threat-intelligence evidence, ML probability and explainable risk.',metrics:['URL Features','OSINT Evidence','ML Prediction','Risk Correlation']},
xss:{label:'Web Output Security',summary:'Compare untrusted input with safe rendering and learn where contextual output encoding and safe DOM APIs prevent XSS.',metrics:['Input Context','DOM Sink','Encoding','AI Explanation']},
sqli:{label:'Query Security',summary:'Inspect how unsafe query construction changes application risk and compare it with parameterized query handling in an isolated mock flow.',metrics:['User Input','Query Shape','Detection','Prepared Query']},
password:{label:'Credential Resilience',summary:'Evaluate a sample password locally using length, character diversity and estimated entropy, then receive defensive improvement guidance.',metrics:['Length','Entropy','Reuse Risk','MFA Guidance']},
malware:{label:'Static Malware Triage',summary:'Walk through a fictional SOC triage flow using file metadata, hashes, strings, indicators and containment decisions without executing malware.',metrics:['Artifact','Hash','Indicators','Containment']},
virus:{label:'Propagation & Containment',summary:'Visualize a fictional infection spreading across hosts and compare propagation with rapid isolation and segmentation.',metrics:['Hosts','Spread','Isolation','Network Control']},
ransomware:{label:'Incident Response',summary:'Practice the first-response sequence for a fictional ransomware event: contain, preserve evidence, assess scope and validate recovery readiness.',metrics:['Containment','Evidence','Backups','Recovery']},
social:{label:'Human Risk Decision Trainer',summary:'Evaluate realistic authority, urgency, impersonation, vishing, smishing and BEC-style requests before choosing a trusted verification path.',metrics:['Tactic','Pressure','Identity','Response']},
weak:{label:'Authentication Control Review',summary:'Measure residual authentication risk as MFA, default-password removal, lockout and reuse controls are enabled.',metrics:['MFA','Defaults','Lockout','Reuse']},
leakage:{label:'Data Exposure Control Review',summary:'Model how encryption, least privilege, private storage, protected logs/backups and DLP reduce exposure risk.',metrics:['Access','Encryption','Storage','DLP']}
};
function m13DemoStrip(){const d=M13_DEMO[M11.module]||M13_DEMO.phishing;return `<section class="m13-demo-strip"><div><span class="m13-kicker">AI-POWERED MODULE DEMO</span><h3>${m11esc(d.label)}</h3><p>${m11esc(d.summary)}</p></div><div class="m13-demo-metrics">${d.metrics.map(x=>`<span>${m11esc(x)}</span>`).join('')}</div></section>`}
function m13LabMeta(l,i){const diff=String(l.difficulty||'Practical');const tasks=l.task_count||l.tasks_count||(Array.isArray(l.tasks)?l.tasks.length:null)||5;const mins=l.duration_minutes||l.estimated_minutes||(i<3?15:i<7?20:25);const xp=l.xp||l.points||(i<3?100:i<7?150:200);return {diff,tasks,mins,xp}}
function m11Labs(){const c=M11.catalog,m=M11.module;let a=[];if(Array.isArray(c?.modules?.[m]))a=c.modules[m];else if(Array.isArray(c?.modules?.[m]?.labs))a=c.modules[m].labs;else if(Array.isArray(c?.labs))a=c.labs.filter(v=>(v.module||v.module_id)===m);a=a.slice(0,10);return `<section id="m11Labs" class="m11-section m13-lab-section"><div class="m11-sectionhead"><div><span class="m13-kicker">HANDS-ON PRACTICE</span><h2>Practical Lab Workspace</h2><p class="muted">Choose any lab. Learning completion is not required. CyberBox, tasks, AI hints, walkthrough and flag validation open inside the lab workspace.</p></div><span class="m13-lab-count">${a.length}/10 Labs</span></div><div class="m11-labs m13-lab-grid">${a.map((l,i)=>{const z=m13LabMeta(l,i),title=l.title||l.name||`Practical Lab ${i+1}`,desc=l.description||l.objective||`Investigate a module-specific ${M13_DEMO[m]?.label||'security'} scenario in the isolated CyberBox and submit evidence.`;return `<article class="m13-lab-card"><div class="m13-lab-top"><span class="m13-lab-no">LAB ${String(i+1).padStart(2,'0')}</span><span class="m13-difficulty ${z.diff.toLowerCase().replace(/\s+/g,'-')}">${m11esc(z.diff)}</span></div><h3>${m11esc(title)}</h3><p class="m13-lab-desc">${m11esc(desc)}</p><div class="m13-lab-meta"><span>◷ ${z.mins} min</span><span>☑ ${z.tasks} tasks</span><span>◆ ${z.xp} XP</span></div><div class="m13-lab-progress"><div><span>Progress</span><b>0%</b></div><span class="m13-track"><i style="width:0%"></i></span></div><button class="btn m13-start" onclick="m11StartLab('${m11esc(l.lab_id||l.id||'')}')">Start Lab <span>→</span></button></article>`}).join('')||'<div class="card">Backend did not return labs.</div>'}</div></section>`}
const M13_PHISH_BODY={
'PH-001':`Hello,<br><br>We detected a sign-in attempt that does not match your recent Microsoft 365 activity. For your protection, access to Outlook and Teams may be temporarily restricted if the activity is not reviewed.<br><br><b>Sign-in details</b><br>Device: Windows 11 / Chrome<br>Location: Frankfurt, Germany<br>Time: 09:08 AM<br>IP address: 198.51.100.42<br><br>If you recognize this activity, no further action is required. If you do not recognize it, use the button below to review the session and confirm your identity.<br><br><span class="mail-cta">Review sign-in activity</span><br><br><small>This verification request expires today.</small><br><br>Regards,<br>Microsoft 365 Security Team`,
'PH-002':`Dear Customer,<br><br>As part of our periodic account review, your KYC profile has been marked as incomplete. To avoid temporary restrictions on UPI, card and online-banking services, please complete verification today.<br><br><b>Reference:</b> KYC-2026-48192<br><b>Status:</b> Pending verification<br><b>Required:</b> Identity and account confirmation<br><br>Please use the secure verification option below. You may be asked to confirm PAN, Aadhaar and card information.<br><br><span class="mail-cta">Complete KYC Verification</span><br><br>If verification is not completed within the stated period, selected services may be limited automatically.<br><br>Customer Verification Desk`,
'PH-004':`Hi,<br><br>I need your help with an urgent supplier settlement before 11:00 AM. The invoice is attached and the vendor has confirmed updated banking details for this payment.<br><br>I am entering a board meeting and will not be available on my usual number. Please keep this request confidential until the transfer is completed because the supplier agreement has not yet been announced internally.<br><br><b>Action requested:</b> Review the attached invoice, process the payment and reply with the transaction confirmation.<br><br>Thanks for handling this quickly.<br><br>Regards,<br>Managing Director`,
'PH-005':`Hello,<br><br><b>Anjali shared a document with you.</b><br><br>File: Placement_Results_2026.pdf<br>Access: View only<br>Shared with: Employee<br>Availability: Until 11:59 PM today<br><br>The document is hosted in the secure document workspace. Sign in with your organization account to view the file before access expires.<br><br><span class="mail-cta">Open shared document</span><br><br>If you were not expecting this file, contact the sender using a known communication channel before opening it.<br><br>Document Sharing Service`,
'PH-006':`Hello Team,<br><br>We are completing the final phase of the MFA platform migration. Our records indicate that your mobile authenticator has not yet been enrolled in the new environment.<br><br><b>Deadline:</b> Today, 5:00 PM<br><b>Impact:</b> Remote access may be unavailable after the migration window<br><br>Scan the code below using your mobile device to continue enrollment.<br><br><div class="qr-demo">▦<small>TRAINING QR</small></div><br>After scanning, sign in and approve the enrollment request.<br><br>IT Service Desk`
};
Object.entries(M13_PHISH_BODY).forEach(([id,body])=>{const e=emails.find(x=>x.id===id);if(e)e.body=body});
function m11Shell(sim){const x=M11_INFO[M11.module];setTitle?.(x.title,x.desc);document.getElementById('content').innerHTML=`<div class="m11-room"><div class="m11-hero"><div><span class="m13-kicker">SECURITY TRAINING MODULE</span><h2>${x.icon} ${x.title}</h2><p>${x.desc}</p></div><span class="badge">${x.risk}</span></div>${m13DemoStrip()}${sim}${m11Common()}${m11Labs()}</div>`}
(function(){if(!document.getElementById('m13Css')){const s=document.createElement('style');s.id='m13Css';s.textContent=`
.m13-kicker{display:inline-block;font-size:.68rem;font-weight:800;letter-spacing:.11em;color:var(--muted,#8291ad);margin-bottom:6px}.m13-demo-strip{display:flex;justify-content:space-between;align-items:center;gap:20px;padding:18px 20px;border:1px solid var(--border,#293750);border-radius:12px;background:linear-gradient(135deg,rgba(79,140,255,.07),rgba(127,127,127,.025))}.m13-demo-strip h3{margin:0 0 5px}.m13-demo-strip p{margin:0;max-width:760px;color:var(--muted,#9ba8c0)}.m13-demo-metrics{display:flex;gap:7px;flex-wrap:wrap;justify-content:flex-end}.m13-demo-metrics span{padding:6px 9px;border:1px solid var(--border,#293750);border-radius:7px;font-size:.72rem;font-weight:700;background:var(--panel,#111a2b)}.m13-lab-section{margin-top:4px}.m13-lab-count{padding:7px 10px;border:1px solid var(--border,#293750);border-radius:8px;font-size:.76rem;font-weight:800}.m13-lab-grid{grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:16px}.m13-lab-card{position:relative;display:flex;flex-direction:column;min-height:305px;padding:18px;border:1px solid var(--border,#d9e2ef);border-radius:14px;background:var(--card,#fff);box-shadow:0 5px 18px rgba(15,23,42,.055);transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease}.m13-lab-card:hover{transform:translateY(-2px);border-color:var(--accent,#4f8cff);box-shadow:0 10px 26px rgba(15,23,42,.09)}.m13-lab-top{display:flex;align-items:center;justify-content:space-between;gap:10px}.m13-lab-no,.m13-difficulty{font-size:.68rem;font-weight:800;letter-spacing:.04em;padding:5px 8px;border:1px solid var(--border,#d9e2ef);border-radius:999px}.m13-difficulty.easy{color:#16835f}.m13-difficulty.moderate,.m13-difficulty.medium{color:#a16207}.m13-difficulty.hard,.m13-difficulty.advanced{color:#c2415d}.m13-lab-card h3{font-size:1rem;margin:15px 0 8px}.m13-lab-desc{color:var(--muted,#64748b);line-height:1.55;margin:0;min-height:72px}.m13-lab-meta{display:flex;gap:12px;flex-wrap:wrap;padding:12px 0;margin-top:auto;border-top:1px solid var(--border,#e2e8f0);font-size:.72rem;color:var(--muted,#64748b)}.m13-lab-progress>div{display:flex;justify-content:space-between;font-size:.7rem;margin-bottom:6px}.m13-track{height:5px;display:block;border-radius:99px;background:rgba(127,127,127,.15);overflow:hidden}.m13-track i{display:block;height:100%;background:var(--accent,#2583e8);border-radius:inherit}.m13-start{width:100%;justify-content:center;margin-top:14px;min-height:40px}.m13-start span{margin-left:5px}.m12-body{font-size:.94rem}.m12-sender .muted{overflow-wrap:anywhere}@media(max-width:760px){.m13-demo-strip{align-items:flex-start;flex-direction:column}.m13-demo-metrics{justify-content:flex-start}.m13-lab-grid{grid-template-columns:1fr}}
`;document.head.appendChild(s)}const apply=()=>{if(typeof renderers!=='undefined')M11_IDS.forEach(m=>renderers[m]=()=>m11Open(m));if(typeof renderers!=='undefined')renderers.phishing=()=>{M11.module='phishing';m11api('/api/labs/catalog').then(c=>{M11.catalog=c;m11Shell(m12Phishing())}).catch(()=>{M11.catalog={};m11Shell(m12Phishing())})}};apply();window.addEventListener('DOMContentLoaded',apply)})();

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 14.0 FINAL UI AUTHORITY
Description: Ensures the professional module-wise simulators, realistic phishing
mail client, AI Coach, real passive OSINT investigator and professional practical
lab catalog are the active renderers instead of legacy screens.
============================================================ */
const CYBERLAB_V14={version:'14.0',modules:['phishing','investigator','xss','sqli','password','malware','virus','ransomware','social','weak','leakage']};
function v14Open(module){
 if(module==='phishing'){
  M11.module='phishing';
  m11api('/api/labs/catalog').then(c=>{M11.catalog=c;m11Shell(m12Phishing())}).catch(()=>{M11.catalog={};m11Shell(m12Phishing())});
  return;
 }
 return m11Open(module);
}
function v14ApplyRenderers(){
 if(typeof renderers==='undefined')return;
 CYBERLAB_V14.modules.forEach(module=>{renderers[module]=()=>v14Open(module)});
}
v14ApplyRenderers();
window.addEventListener('DOMContentLoaded',v14ApplyRenderers);

/* Professional catalog cards: feature chips are intentionally moved into the
actual lab workspace. The catalog focuses on objective, difficulty, time, tasks,
XP and progress, like a production training platform. */
function m11Labs(){
 const c=M11.catalog,m=M11.module;
 let labs=[];
 if(Array.isArray(c?.modules?.[m]))labs=c.modules[m];
 else if(Array.isArray(c?.modules?.[m]?.labs))labs=c.modules[m].labs;
 else if(Array.isArray(c?.labs))labs=c.labs.filter(v=>(v.module||v.module_id)===m);
 labs=labs.slice(0,10);
 return `<section id="m11Labs" class="m11-section v14-labs-section"><div class="m11-sectionhead"><div><span class="v14-eyebrow">PRACTICAL PERFORMANCE</span><h2>Hands-on Security Labs</h2><p class="muted">Start any practical at any time. CyberBox, tasks, AI hints, walkthrough and dynamic flag validation open inside the lab workspace.</p></div><span class="v14-count">${labs.length}/10 LABS</span></div><div class="v14-lab-grid">${labs.map((lab,i)=>{const z=m13LabMeta(lab,i);const title=lab.title||lab.name||`Practical Lab ${i+1}`;const desc=lab.description||lab.objective||`Investigate a ${M11_INFO[m]?.title||'cybersecurity'} case, collect evidence and complete the defensive objective in the isolated CyberBox.`;return `<article class="v14-lab-card"><div class="v14-lab-head"><span class="v14-lab-id">LAB ${String(i+1).padStart(2,'0')}</span><span class="v14-diff ${String(z.diff).toLowerCase().replace(/\s+/g,'-')}">${m11esc(z.diff)}</span></div><div class="v14-lab-title"><h3>${m11esc(title)}</h3><span class="v14-status">NOT STARTED</span></div><p>${m11esc(desc)}</p><div class="v14-meta"><span><b>${z.mins}</b> min</span><span><b>${z.tasks}</b> tasks</span><span><b>${z.xp}</b> XP</span></div><div class="v14-progress"><div><span>Lab progress</span><b>0%</b></div><i><em style="width:0%"></em></i></div><button class="btn v14-start" onclick="m11StartLab('${m11esc(lab.lab_id||lab.id||'')}')">Start Practical <span>→</span></button></article>`}).join('')||'<div class="card">Backend did not return labs for this module.</div>'}</div></section>`;
}

/* Phishing training mail is rendered as a realistic enterprise inbox message.
All domains and addresses remain fictional training examples. */
function m12Phishing(){
 const e=emails[S.phishIndex],signals=(e.signals||[]).map(x=>`<li>${m11esc(x)}</li>`).join('');
 return `<section class="v14-mail"><div class="v14-mailbar"><div><span class="v14-mail-product">SECURITY TRAINING INBOX</span><span class="muted">Case ${m11esc(e.id)} · ${S.phishIndex+1}/${emails.length}</span></div><div class="row"><button class="btn secondary" onclick="m12ToggleHeaders()">Message details</button><button class="btn secondary" onclick="m12InspectLink()">Inspect destination</button></div></div><div class="v14-mail-main"><div class="v14-subject"><div><span class="v14-category">${m11esc(e.cat)}</span><h2>${m11esc(e.sub)}</h2></div><span class="muted">${m11esc(e.received)}</span></div><div class="v14-sender"><div class="v14-avatar">${m11esc((e.displayFrom||'M')[0])}</div><div class="v14-sender-text"><b>${m11esc(e.displayFrom)}</b><span>${m11esc(e.from)}</span><small>To: ${m11esc(e.to)}</small></div></div><div id="m12Headers" class="v14-headers hidden"><div><span>FROM</span><b>${m11esc(e.from)}</b></div><div><span>REPLY-TO</span><b>${m11esc(e.replyTo)}</b></div><div><span>AUTHENTICATION</span><b>${m11esc(e.auth)}</b></div><div><span>ATTACHMENT</span><b>${m11esc(e.attachment)}</b></div></div><div class="v14-message">${e.body}</div><div class="v14-destination"><span>Observed destination / training evidence</span><code>${m11esc(e.link)}</code></div><div class="v14-mail-actions"><button class="btn v14-safe" onclick="m12Judge(false)">Mark as Safe</button><button class="btn danger" onclick="m12Judge(true)">Report Phishing</button><button class="btn secondary" onclick="m11NextPhish()">Next Email →</button></div><div id="m11Coach">${m11Coach('Analyze sender identity, Reply-To, authentication, destination, attachment, requested action and social-engineering pressure before making a decision.')}</div><div id="m12Evidence" class="v14-evidence hidden"><div class="v14-evidence-head"><h3>AI-Assisted Evidence Review</h3><span>TRAINING ANALYSIS</span></div><ul>${signals}</ul><p><b>Analyst conclusion:</b> ${m11esc(e.why)}</p></div></div></section><section class="m11-grid2 m11-section"><div class="card"><span class="v14-eyebrow">ANALYST METHOD</span><h3>Advanced Phishing Triage</h3><p>Correlate identity, intent, destination, authentication, attachment type and pressure tactics. Passing SPF, DKIM or DMARC for an attacker-owned domain does not prove the claimed organization is genuine.</p></div><div class="card"><span class="v14-eyebrow">REAL PASSIVE ANALYSIS</span><h3>Investigate a URL with AI + OSINT</h3><p>Use the project's real passive investigator for URL structure, DNS/IP, RDAP, TLS, threat intelligence, ML probability, risk correlation and AI explanation.</p><button class="btn" onclick="show('investigator')">Open AI / OSINT Investigator →</button></div></section>`;
}

(function(){
 if(document.getElementById('v14Css'))return;
 const s=document.createElement('style');s.id='v14Css';s.textContent=`
.v14-eyebrow,.v14-mail-product{display:block;font-size:.68rem;font-weight:800;letter-spacing:.12em;color:var(--muted,#718096);margin-bottom:6px}.v14-count{font-size:.72rem;font-weight:800;padding:7px 10px;border:1px solid var(--border,#dbe3ef);border-radius:999px}.v14-lab-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-top:16px}.v14-lab-card{display:flex;flex-direction:column;min-height:330px;padding:20px;border:1px solid var(--border,#dbe3ef);border-radius:14px;background:var(--card,#fff);box-shadow:0 4px 14px rgba(15,23,42,.045);transition:.18s ease}.v14-lab-card:hover{transform:translateY(-2px);border-color:var(--accent,#2583e8);box-shadow:0 12px 28px rgba(15,23,42,.08)}.v14-lab-head,.v14-lab-title,.v14-meta,.v14-progress>div{display:flex;align-items:center;justify-content:space-between;gap:10px}.v14-lab-id,.v14-diff,.v14-status,.v14-category{font-size:.66rem;font-weight:800;letter-spacing:.04em;border:1px solid var(--border,#dbe3ef);border-radius:999px;padding:5px 8px}.v14-diff.easy{color:#16835f}.v14-diff.moderate,.v14-diff.medium{color:#a16207}.v14-diff.hard,.v14-diff.advanced{color:#c2415d}.v14-lab-title{align-items:flex-start;margin:16px 0 8px}.v14-lab-title h3{margin:0;font-size:1.02rem}.v14-status{white-space:nowrap;color:var(--muted,#64748b);font-size:.59rem}.v14-lab-card>p{color:var(--muted,#64748b);line-height:1.55;margin:0;min-height:72px}.v14-meta{justify-content:flex-start;gap:18px;margin-top:auto;padding:14px 0 12px;border-top:1px solid var(--border,#e5eaf2);font-size:.72rem;color:var(--muted,#64748b)}.v14-meta b{color:var(--text,#111827)}.v14-progress{font-size:.69rem;color:var(--muted,#64748b)}.v14-progress i{display:block;height:5px;margin-top:7px;background:rgba(127,127,127,.16);border-radius:999px;overflow:hidden}.v14-progress em{display:block;height:100%;background:var(--accent,#2583e8)}.v14-start{width:100%;justify-content:center;margin-top:15px;min-height:42px}.v14-mail{border:1px solid var(--border,#dbe3ef);border-radius:14px;background:var(--card,#fff);overflow:hidden}.v14-mailbar{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 18px;border-bottom:1px solid var(--border,#dbe3ef);background:rgba(127,127,127,.025)}.v14-mailbar>div:first-child{display:flex;gap:9px;align-items:center;flex-wrap:wrap}.v14-mail-product{margin:0}.v14-mail-main{max-width:1040px;margin:auto;padding-bottom:22px}.v14-subject{display:flex;justify-content:space-between;gap:20px;align-items:flex-start;padding:26px 26px 12px}.v14-subject h2{margin:8px 0 0;font-size:1.35rem;line-height:1.35}.v14-sender{display:flex;gap:12px;align-items:center;padding:8px 26px 22px}.v14-avatar{width:44px;height:44px;flex:0 0 44px;border-radius:50%;display:grid;place-items:center;background:rgba(37,131,232,.12);font-weight:800}.v14-sender-text{display:grid;gap:2px}.v14-sender-text span,.v14-sender-text small{color:var(--muted,#64748b);overflow-wrap:anywhere}.v14-headers{margin:0 26px 16px;padding:14px 16px;border:1px solid var(--border,#dbe3ef);border-radius:9px;background:rgba(127,127,127,.025);display:grid;gap:9px}.v14-headers>div{display:grid;grid-template-columns:120px 1fr;gap:10px;font-size:.78rem}.v14-headers span{font-size:.64rem;letter-spacing:.08em;color:var(--muted,#64748b)}.v14-message{padding:26px;border-top:1px solid var(--border,#dbe3ef);line-height:1.72;min-height:260px}.v14-message .mail-cta{display:inline-block;padding:10px 17px;border-radius:6px;background:#2563eb;color:#fff;font-weight:700}.v14-destination{margin:0 26px 16px;padding:12px 14px;border:1px dashed var(--border,#dbe3ef);border-radius:8px}.v14-destination span,.v14-destination code{display:block}.v14-destination span{font-size:.68rem;color:var(--muted,#64748b);margin-bottom:5px}.v14-destination code{overflow-wrap:anywhere}.v14-mail-actions{display:flex;gap:9px;flex-wrap:wrap;padding:0 26px 18px}.v14-safe{background:#159f78}.v14-mail .m11-coach,.v14-evidence{margin:0 26px 18px}.v14-evidence{padding:16px;border:1px solid var(--border,#dbe3ef);border-radius:10px}.v14-evidence-head{display:flex;justify-content:space-between;gap:12px}.v14-evidence-head h3{margin:0}.v14-evidence-head span{font-size:.62rem;font-weight:800;color:var(--muted,#64748b)}@media(max-width:760px){.v14-lab-grid{grid-template-columns:1fr}.v14-mailbar,.v14-subject{align-items:flex-start;flex-direction:column}.v14-headers>div{grid-template-columns:1fr}.v14-mail-main{width:100%}.v14-message,.v14-subject,.v14-sender{padding-left:18px;padding-right:18px}.v14-destination,.v14-mail .m11-coach,.v14-evidence{margin-left:18px;margin-right:18px}.v14-mail-actions{padding-left:18px;padding-right:18px}}
 `;document.head.appendChild(s);
})();

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 15.0
Description: Dedicated module lab pages with top/bottom lab navigation,
advanced module-specific SOC workflows, progress analytics, search/filter,
resume state, skill mapping, evidence-focused lab cards and preserved
real passive AI/OSINT investigation.
============================================================ */
const V15_LAB_FEATURES={
 phishing:{track:'Email Threat Hunting',skills:['Header Forensics','URL Triage','DNS/RDAP','BEC Analysis','QR Phishing','Attachment Triage','SPF/DKIM/DMARC','Evidence Reporting'],cases:['Header & Identity Forensics','Lookalike Domain Investigation','BEC Payment-Fraud Case','QR Phishing Triage','Attachment Evidence Review','Authentication Chain Analysis','Credential-Lure Investigation','Spear-Phishing Correlation','Campaign IOC Correlation','SOC Phishing Incident Report']},
 investigator:{track:'OSINT Threat Intelligence',skills:['URL Features','DNS Intelligence','IP/RDAP','TLS','Threat Intel','ML Correlation','Evidence Confidence','Analyst Reporting'],cases:['URL Structure Intelligence','DNS Infrastructure Mapping','IP & Hosting Attribution','RDAP Registration Timeline','TLS Certificate Investigation','Threat-Intel Correlation','ML vs Evidence Comparison','Lookalike Infrastructure Hunt','Multi-Source Risk Correlation','Full OSINT Case Report']},
 xss:{track:'Web Defense Engineering',skills:['Source/Sink Mapping','Context Encoding','DOM Safety','CSP','Sanitization','Template Safety','Stored XSS Review','Evidence Reporting'],cases:['Reflected Input Trace','HTML Context Review','Attribute Context Review','DOM Source-to-Sink Map','Stored Content Investigation','Encoding Failure Analysis','Sanitization Control Review','CSP Evidence Review','Template Safety Audit','Secure Remediation Report']},
 sqli:{track:'Secure Database Defense',skills:['Query Tracing','Parameter Binding','Log Review','Error Analysis','Least Privilege','ORM Safety','Input Boundaries','Remediation'],cases:['Query Construction Review','Login Parameter Investigation','Search Filter Analysis','Database Error Triage','Prepared Statement Validation','ORM Query Safety Review','DB Privilege Audit','Log Correlation Case','Injection Detection Engineering','Secure Data-Layer Report']},
 password:{track:'Identity Security Engineering',skills:['Entropy','Password Policy','MFA','Password Managers','Breach Response','Recovery','Risk Scoring','Identity Controls'],cases:['Password Strength Analysis','Passphrase Design','Reuse Risk Investigation','MFA Control Review','Password Manager Strategy','Credential Exposure Response','Recovery Flow Audit','Policy Comparison','Identity Risk Correlation','Authentication Hardening Report']},
 malware:{track:'Malware Triage & DFIR',skills:['Hashing','Metadata','Strings','IOC Extraction','Persistence','Process Review','Network IOCs','Containment'],cases:['File Identity & Hashing','Metadata Triage','Static Strings Investigation','IOC Extraction','Persistence Evidence Review','Process Artifact Analysis','Network Indicator Correlation','Suspicious Script Triage','Containment Decision Case','Malware Triage Report']},
 virus:{track:'Propagation & Containment',skills:['Host Mapping','Segmentation','Patch Risk','Lateral Movement','Isolation','Telemetry','Timeline','Recovery'],cases:['Initial Host Mapping','Propagation Timeline','Network Segment Review','Patch Exposure Analysis','Credential Spread Case','Isolation Strategy','Telemetry Correlation','Containment Validation','Recovery Prioritization','Propagation Incident Report']},
 ransomware:{track:'Ransomware Incident Response',skills:['Containment','Timeline','File Events','Backup Health','IOC Correlation','Evidence Preservation','Recovery','IR Reporting'],cases:['Initial Alert Triage','File-Change Timeline','Ransom Note Evidence','Backup Disruption Review','Process & Service Analysis','Network IOC Correlation','Host Isolation Decision','Recovery Readiness','Post-Incident Evidence Review','Ransomware IR Report']},
 social:{track:'Human Risk Defense',skills:['Pretext Analysis','Identity Verification','BEC','Vishing','Smishing','Physical Security','Reporting','Decision Making'],cases:['Helpdesk Impersonation','Executive Authority Pressure','Vendor Payment Change','Vishing Verification','Smishing Decision Case','Tailgating Scenario','USB Baiting Response','Recruiter Pretext Review','Multi-Channel Social Attack','Human-Risk Incident Report']},
 weak:{track:'Authentication Hardening',skills:['Default Credentials','MFA','Lockout','Rate Limiting','Reuse','Audit Logs','Anomaly Detection','Policy'],cases:['Default Credential Audit','MFA Coverage Review','Lockout Policy Analysis','Rate-Limit Validation','Password Reuse Risk','Authentication Log Review','Suspicious Login Triage','Service Account Review','Layered Control Assessment','Identity Hardening Report']},
 leakage:{track:'Data Protection & DLP',skills:['Classification','Least Privilege','Cloud Sharing','Secrets','Logs','Backups','DLP','Incident Response'],cases:['Public Link Exposure','Cloud Permission Audit','Repository Secret Review','Log Data Exposure','Backup Access Review','Data Classification Case','Least-Privilege Remediation','DLP Policy Analysis','Exposure Timeline Correlation','Data Exposure Incident Report']}
};
const V15={catalog:null,module:null,query:'',difficulty:'all'};
function v15LabsFor(module){const c=V15.catalog||M11.catalog||{};let a=[];if(Array.isArray(c?.modules?.[module]))a=c.modules[module];else if(Array.isArray(c?.modules?.[module]?.labs))a=c.modules[module].labs;else if(Array.isArray(c?.labs))a=c.labs.filter(x=>(x.module||x.module_id)===module);return a.slice(0,10)}
function v15ProgressKey(module,id){return `cyberlab_lab_${module}_${id}`}
function v15Progress(module,lab){const id=lab.lab_id||lab.id||'lab';try{const x=JSON.parse(localStorage.getItem(v15ProgressKey(module,id))||'{}');return {progress:Number(x.progress)||0,status:x.status||'Not Started',last:x.last||''}}catch(_){return {progress:0,status:'Not Started',last:''}}}
function v15ModuleStats(module,labs){const p=labs.map(l=>v15Progress(module,l)),done=p.filter(x=>x.progress>=100).length,active=p.filter(x=>x.progress>0&&x.progress<100).length,xp=labs.reduce((n,l,i)=>n+(p[i].progress>=100?m13LabMeta(l,i).xp:0),0);return {done,active,xp,total:labs.length,percent:labs.length?Math.round(done/labs.length*100):0}}
function v15LabButton(position='top'){return `<div class="v15-lab-cta ${position}"><div><span class="v14-eyebrow">HANDS-ON CYBER RANGE</span><b>Ready for practical investigation?</b><small>10 isolated, module-specific labs with CyberBox, evidence, AI hints, walkthroughs and dynamic flags.</small></div><button class="btn v15-openlabs" onclick="v15OpenLabs('${m11esc(M11.module)}')">Open Practical Labs <span>→</span></button></div>`}
function v15Shell(sim){const x=M11_INFO[M11.module];setTitle?.(x.title,x.desc);document.getElementById('content').innerHTML=`<div class="m11-room v15-room"><div class="m11-hero"><div><span class="v14-eyebrow">AI SECURITY TRAINING MODULE</span><h2>${x.icon} ${x.title}</h2><p>${x.desc}</p></div><span class="badge">${x.risk}</span></div>${v15LabButton('top')}${typeof m13DemoStrip==='function'?m13DemoStrip():''}${sim}${m11Common()}${v15LabButton('bottom')}</div>`}
window.v15OpenLabs=async module=>{V15.module=module;M11.module=module;try{V15.catalog=await m11api('/api/labs/catalog')}catch(_){V15.catalog=M11.catalog||{}};v15RenderLabPage()};
window.v15BackToModule=()=>m11Open(V15.module||M11.module);
window.v15Filter=()=>{V15.query=(document.getElementById('v15Search')?.value||'').toLowerCase().trim();V15.difficulty=document.getElementById('v15Diff')?.value||'all';v15RenderCards()};
window.v15ResetFilters=()=>{V15.query='';V15.difficulty='all';v15RenderLabPage()};
function v15RenderLabPage(){const module=V15.module,x=M11_INFO[module],labs=v15LabsFor(module),stats=v15ModuleStats(module,labs),pack=V15_LAB_FEATURES[module]||V15_LAB_FEATURES.phishing;setTitle?.(`${x.icon} ${x.title} — Labs`,`${pack.track} • dedicated practical cyber range`);document.getElementById('content').innerHTML=`<div class="v15-catalog"><div class="v15-catalog-head"><div><button class="btn secondary" onclick="v15BackToModule()">← Back to Module</button><span class="v14-eyebrow">${m11esc(pack.track)}</span><h2>${m11esc(x.title)} Practical Labs</h2><p>Independent hands-on cases. Start any lab without completing learning scenarios.</p></div><div class="v15-ring"><b>${stats.percent}%</b><small>TRACK</small></div></div><div class="v15-statgrid"><div><small>LABS</small><b>${stats.total}/10</b></div><div><small>COMPLETED</small><b>${stats.done}</b></div><div><small>IN PROGRESS</small><b>${stats.active}</b></div><div><small>XP EARNED</small><b>${stats.xp}</b></div></div><div class="v15-skillmap"><span>SKILL MAP</span>${pack.skills.map(s=>`<i>${m11esc(s)}</i>`).join('')}</div><div class="v15-tools"><input id="v15Search" class="input" placeholder="Search labs, skills or case..." value="${m11esc(V15.query)}" oninput="v15Filter()"><select id="v15Diff" class="input" onchange="v15Filter()"><option value="all">All difficulty</option><option value="easy" ${V15.difficulty==='easy'?'selected':''}>Easy</option><option value="moderate" ${V15.difficulty==='moderate'?'selected':''}>Moderate</option><option value="advanced" ${V15.difficulty==='advanced'?'selected':''}>Advanced</option></select><button class="btn secondary" onclick="v15ResetFilters()">Reset</button></div><div id="v15Cards"></div></div>`;v15RenderCards()}
function v15RenderCards(){const module=V15.module,labs=v15LabsFor(module),pack=V15_LAB_FEATURES[module]||V15_LAB_FEATURES.phishing;const rows=labs.map((lab,i)=>{const meta=m13LabMeta(lab,i),caseName=pack.cases[i]||lab.title||`Investigation ${i+1}`,title=lab.title||lab.name||caseName,desc=lab.description||lab.objective||`Investigate ${caseName.toLowerCase()}, collect defensible evidence and complete the case objective.`,progress=v15Progress(module,lab),diff=String(meta.diff||'Practical'),hay=`${title} ${desc} ${caseName} ${pack.skills.join(' ')}`.toLowerCase();if(V15.query&&!hay.includes(V15.query))return '';if(V15.difficulty!=='all'&&!diff.toLowerCase().includes(V15.difficulty))return '';const status=progress.progress>=100?'Completed':progress.progress>0?'Resume':'Not Started';return `<article class="v15-card"><div class="v15-cardtop"><span>CASE ${String(i+1).padStart(2,'0')}</span><span class="v14-diff ${diff.toLowerCase().replace(/\s+/g,'-')}">${m11esc(diff)}</span></div><div class="v15-cardbody"><small>${m11esc(caseName)}</small><h3>${m11esc(title)}</h3><p>${m11esc(desc)}</p><div class="v15-case-tags"><i>Evidence Locker</i><i>AI Analyst</i><i>Dynamic Flag</i></div></div><div class="v15-cardmeta"><span><b>${meta.mins}</b> min</span><span><b>${meta.tasks}</b> tasks</span><span><b>${meta.xp}</b> XP</span></div><div class="v15-pbar"><div><span>${status}</span><b>${progress.progress}%</b></div><i><em style="width:${Math.min(100,progress.progress)}%"></em></i></div><button class="btn" onclick="v15StartLab('${m11esc(lab.lab_id||lab.id||'')}',${i})">${progress.progress>0&&progress.progress<100?'Resume Investigation':'Open Lab Workspace'} →</button></article>`}).join('');document.getElementById('v15Cards').innerHTML=`<div class="v15-grid">${rows||'<div class="card"><h3>No matching labs</h3><p>Change the search or difficulty filter.</p></div>'}</div>`}
window.v15StartLab=(id,index)=>{const module=V15.module||M11.module;try{const k=v15ProgressKey(module,id),old=JSON.parse(localStorage.getItem(k)||'{}');localStorage.setItem(k,JSON.stringify({...old,progress:Math.max(1,Number(old.progress)||0),status:'In Progress',last:new Date().toISOString()}))}catch(_){};sessionStorage.setItem('cyberlab_active_module',module);sessionStorage.setItem('cyberlab_active_lab',id);sessionStorage.setItem('cyberlab_active_case',String(index));return m11StartLab(id)};
/* Override only the final module shell. Existing safe simulators and the real
/api/analyze investigator remain authoritative; labs move to their own page. */
function m11Shell(sim){return v15Shell(sim)}
(function(){if(document.getElementById('v15Css'))return;const s=document.createElement('style');s.id='v15Css';s.textContent=`
.v15-room{gap:20px}.v15-lab-cta{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:18px 20px;border:1px solid var(--border,#dbe3ef);border-radius:14px;background:linear-gradient(135deg,rgba(37,99,235,.08),rgba(14,165,233,.035))}.v15-lab-cta>div{display:grid;gap:3px}.v15-lab-cta b{font-size:1.02rem}.v15-lab-cta small{color:var(--muted,#64748b);line-height:1.45}.v15-openlabs{white-space:nowrap;min-height:44px}.v15-catalog{display:grid;gap:18px}.v15-catalog-head{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:22px;border:1px solid var(--border,#dbe3ef);border-radius:16px;background:var(--card,#fff)}.v15-catalog-head h2{margin:7px 0}.v15-catalog-head .btn{margin-bottom:16px}.v15-ring{width:92px;height:92px;flex:0 0 92px;border:8px solid rgba(37,99,235,.16);border-top-color:var(--accent,#2583e8);border-radius:50%;display:grid;place-content:center;text-align:center}.v15-ring b{font-size:1.25rem}.v15-ring small{font-size:.58rem;letter-spacing:.08em}.v15-statgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.v15-statgrid>div{padding:14px 16px;border:1px solid var(--border,#dbe3ef);border-radius:11px;background:var(--card,#fff)}.v15-statgrid small{display:block;font-size:.62rem;letter-spacing:.08em;color:var(--muted,#64748b)}.v15-statgrid b{display:block;font-size:1.25rem;margin-top:5px}.v15-skillmap{display:flex;align-items:center;gap:7px;flex-wrap:wrap;padding:13px 15px;border:1px solid var(--border,#dbe3ef);border-radius:11px}.v15-skillmap>span{font-size:.65rem;font-weight:800;letter-spacing:.08em;margin-right:4px}.v15-skillmap i,.v15-case-tags i{font-style:normal;font-size:.68rem;padding:5px 8px;border-radius:999px;background:rgba(37,99,235,.08);border:1px solid rgba(37,99,235,.15)}.v15-tools{display:grid;grid-template-columns:1fr 190px auto;gap:9px}.v15-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(285px,1fr));gap:15px}.v15-card{display:flex;flex-direction:column;min-height:390px;padding:19px;border:1px solid var(--border,#dbe3ef);border-radius:14px;background:var(--card,#fff);transition:.18s ease}.v15-card:hover{transform:translateY(-2px);border-color:var(--accent,#2583e8);box-shadow:0 12px 30px rgba(15,23,42,.08)}.v15-cardtop,.v15-cardmeta,.v15-pbar>div{display:flex;justify-content:space-between;align-items:center;gap:10px}.v15-cardtop>span:first-child{font-size:.66rem;font-weight:800;letter-spacing:.08em}.v15-cardbody{padding:16px 0}.v15-cardbody>small{color:var(--accent,#2583e8);font-weight:700}.v15-cardbody h3{margin:5px 0 8px}.v15-cardbody p{color:var(--muted,#64748b);line-height:1.5;min-height:64px}.v15-case-tags{display:flex;gap:5px;flex-wrap:wrap}.v15-cardmeta{margin-top:auto;padding:13px 0;border-top:1px solid var(--border,#dbe3ef);font-size:.72rem;color:var(--muted,#64748b)}.v15-cardmeta b{color:var(--text,#111827)}.v15-pbar{margin-bottom:13px;font-size:.68rem;color:var(--muted,#64748b)}.v15-pbar i{display:block;height:5px;margin-top:6px;border-radius:999px;overflow:hidden;background:rgba(127,127,127,.16)}.v15-pbar em{display:block;height:100%;background:var(--accent,#2583e8)}.v15-card>.btn{width:100%;justify-content:center}@media(max-width:760px){.v15-lab-cta,.v15-catalog-head{align-items:flex-start;flex-direction:column}.v15-openlabs{width:100%}.v15-statgrid{grid-template-columns:repeat(2,1fr)}.v15-tools{grid-template-columns:1fr}.v15-ring{width:78px;height:78px;flex-basis:78px}.v15-grid{grid-template-columns:1fr}}
`;document.head.appendChild(s)})();
/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 17.0 Advanced Dynamic CyberLab
Description: Dynamic API-driven lab catalog, Kali-style CyberBox, separate walkthrough hints, lab-specific commands, live session metadata and reliable lab navigation.
============================================================ */
const V17={module:null,lab:null,session:null,history:[]};
function v17e(v){return typeof m11esc==='function'?m11esc(v):String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function v17arr(v){return Array.isArray(v)?v:[]}
function v17obj(v){return v&&typeof v==='object'?v:{}}
function v17module(){return sessionStorage.getItem('cyberlab_active_module')||V15.module||M11.module||'phishing'}
function v17sid(){return V17.session?.session_id||V17.session?.id||''}
function v17prompt(){const s=v17obj(V17.session),m=v17module(),n=String(s.lab_number||sessionStorage.getItem('cyberlab_active_case')||'1').padStart(2,'0');return s.prompt||`kali@cyberlab:~/cases/${m}-${n}$`}
function v17commands(){const l=v17obj(V17.lab),s=v17obj(V17.session);return v17arr(s.available_commands||s.commands||l.available_commands||l.commands||l.tool_plan||l.tools).map(x=>typeof x==='object'?(x.command||x.name||x.tool||''):x).filter(Boolean)}
function v17walk(){const l=v17obj(V17.lab);return v17arr(l.walkthrough_hints||l.walkthrough||l.walkthrough_steps||l.hints)}
function v17tasks(){const l=v17obj(V17.lab);return v17arr(l.tasks||l.objectives||l.steps)}
function v17meta(){const s=v17obj(V17.session);return {target:s.target_ip||s.target?.ip||s.target||'Assigned after session start',analyst:s.analyst_ip||s.kali_ip||s.client_ip||'10.13.x.10',gateway:s.gateway||s.gateway_ip||'10.13.x.1',network:s.network||s.scope||'CyberLab Private Range',status:s.status||'RUNNING'}}
function v17renderWalk(){const w=v17walk();if(!w.length)return '<p class="muted">No walkthrough hint is exposed for this lab. Use the objectives and the lab-specific command list.</p>';return `<div class="v17-walk">${w.map((x,i)=>{const o=typeof x==='object'?x:{hint:x};const title=o.title||o.step||`Hint ${i+1}`,hint=o.hint||o.text||o.description||o.guidance||String(x),cmd=o.command||o.try||'';return `<article><span>${String(i+1).padStart(2,'0')}</span><div><b>${v17e(title)}</b><p>${v17e(hint)}</p>${cmd?`<small>Try: <code>${v17e(cmd)}</code></small>`:''}</div></article>`}).join('')}</div>`}
function v17renderTasks(){const a=v17tasks();return a.length?`<ol class="v17-tasks">${a.map(x=>`<li>${v17e(typeof x==='object'?(x.title||x.task||x.description||x.objective||JSON.stringify(x)):x)}</li>`).join('')}</ol>`:'<p class="muted">Use the case briefing, investigate the assigned target and complete the evidence objectives returned by the backend.</p>'}
function v17renderCommands(){const a=v17commands();return a.length?a.map(x=>`<button type="button" class="v17-cmd" onclick="v17UseCommand('${String(x).replace(/\\/g,'\\\\').replace(/'/g,"\\'")}')"><code>${v17e(x)}</code></button>`).join(''):'<span class="muted">Run <code>help</code> in Kali to load the commands available for this specific practical.</span>'}
window.v17UseCommand=c=>{const i=document.getElementById('v17Command');if(i){i.value=c;i.focus()}};
function v17RenderLab(){const l=v17obj(V17.lab),m=v17meta(),title=l.title||l.name||'CyberLab Investigation',desc=l.description||l.briefing||l.objective||'Complete the assigned defensive investigation in the isolated CyberLab.';setTitle?.(`${M11_INFO[v17module()]?.icon||'🛡️'} ${title}`,'Dynamic practical workspace • Kali CyberLab • backend-authoritative session');document.getElementById('content').innerHTML=`<div class="v17-lab"><section class="card v17-head"><div><button class="btn secondary" onclick="v17BackToLabs()">← Back to Labs</button><span class="badge">${v17e(l.difficulty||'PRACTICAL')}</span><h2>${v17e(title)}</h2><p>${v17e(desc)}</p></div><div class="v17-status"><i></i>${v17e(m.status)}</div></section><section class="v17-net"><div><small>TARGET IP</small><b>${v17e(m.target)}</b></div><div><small>KALI IP</small><b>${v17e(m.analyst)}</b></div><div><small>GATEWAY</small><b>${v17e(m.gateway)}</b></div><div><small>NETWORK</small><b>${v17e(m.network)}</b></div></section><div class="v17-grid"><section class="card"><span class="v14-eyebrow">CASE OBJECTIVES</span><h3>Tasks</h3>${v17renderTasks()}</section><section class="card"><span class="v14-eyebrow">GUIDANCE</span><h3>Walkthrough Hints</h3><p class="muted">Hints guide the investigation but do not reveal the final answer or flag.</p>${v17renderWalk()}</section></div><section class="card"><div class="v17-termhead"><div><span class="v14-eyebrow">ISOLATED TRAINING MACHINE</span><h3>Kali CyberLab</h3></div><span class="badge">KALI LINUX</span></div><div class="v17-quick">${v17renderCommands()}</div><pre id="v17Terminal" class="terminal">${v17e(V17.session?.banner||`${v17prompt()} session ready\nType help to inspect this lab's available commands.`)}</pre><form id="v17CommandForm" class="row v17-command"><span>${v17e(v17prompt())}</span><input id="v17Command" class="input" autocomplete="off" placeholder="Enter lab-specific command"><button class="btn" type="submit">Run</button></form></section><section class="card"><h3>Flag Submission</h3><p class="muted">The backend unlocks the session flag only after the required investigation objectives are satisfied.</p><div class="row"><input id="v17Flag" class="input" style="flex:1" placeholder="FLAG{...}"><button class="btn" onclick="v17SubmitFlag()" type="button">Submit Flag</button></div><div id="v17FlagResult"></div></section></div>`;document.getElementById('v17CommandForm').onsubmit=e=>{e.preventDefault();v17RunCommand()}}
window.v17BackToLabs=()=>v15OpenLabs(v17module());
window.v17RunCommand=async()=>{const input=document.getElementById('v17Command'),term=document.getElementById('v17Terminal'),command=input?.value.trim();if(!command||!v17sid())return;input.value='';term.textContent+=`\n${v17prompt()} ${command}\n`;try{const d=await m11api('/api/labs/command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:v17sid(),command})});const output=d.output||d.message||d.result||JSON.stringify(d,null,2);term.textContent+=`${output}\n`;if(d.target_ip)V17.session.target_ip=d.target_ip;if(d.available_commands)V17.session.available_commands=d.available_commands;term.scrollTop=term.scrollHeight}catch(e){term.textContent+=`[error] ${e.message}\n`;term.scrollTop=term.scrollHeight}};
window.v17SubmitFlag=async()=>{const flag=document.getElementById('v17Flag')?.value.trim(),box=document.getElementById('v17FlagResult');if(!flag||!v17sid())return;try{const d=await m11api('/api/labs/submit-flag',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:v17sid(),flag})});const ok=d.correct===true||d.success===true;box.innerHTML=`<div class="clue ${ok?'':'bad'}"><b>${v17e(d.message||d.status||(ok?'Lab completed.':'Flag not accepted.'))}</b>${d.xp!=null?`<br>XP: ${v17e(d.xp)}`:''}</div>`;if(ok){const id=V17.lab?.lab_id||V17.lab?.id||sessionStorage.getItem('cyberlab_active_lab');try{const k=v15ProgressKey(v17module(),id);localStorage.setItem(k,JSON.stringify({progress:100,status:'Completed',xp:Number(d.xp||100),last:new Date().toISOString()}))}catch(_){}}}catch(e){box.innerHTML=`<div class="clue bad">${v17e(e.message)}</div>`}};
window.v15StartLab=async(id,index)=>{const module=V15.module||M11.module||'phishing';sessionStorage.setItem('cyberlab_active_module',module);sessionStorage.setItem('cyberlab_active_lab',id);sessionStorage.setItem('cyberlab_active_case',String(index+1));document.getElementById('content').innerHTML='<div class="card"><h2>Preparing isolated Kali lab...</h2><p class="muted">Loading the case, target network and lab-specific tools.</p></div>';try{const [details,session]=await Promise.all([m11api(`/api/labs/details/${encodeURIComponent(id)}`),m11api('/api/labs/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({lab_id:id})})]);V17.module=module;V17.lab=details;V17.session=session;CYBERLAB_V8_STATE.lab=details;CYBERLAB_V8_STATE.session=session;try{const k=v15ProgressKey(module,id),old=JSON.parse(localStorage.getItem(k)||'{}');localStorage.setItem(k,JSON.stringify({...old,progress:Math.max(5,Number(old.progress)||0),status:'In Progress',last:new Date().toISOString()}))}catch(_){};v17RenderLab()}catch(e){document.getElementById('content').innerHTML=`<div class="clue bad"><b>Lab could not start.</b><br>${v17e(e.message)}<br><br><button class="btn secondary" onclick="v15OpenLabs('${v17e(module)}')">← Back to Labs</button></div>`}};
v15RenderCards=function(){const module=V15.module,labs=v15LabsFor(module),pack=V15_LAB_FEATURES[module]||V15_LAB_FEATURES.phishing;const rows=labs.map((lab,i)=>{const meta=m13LabMeta(lab,i),caseName=pack.cases[i]||lab.title||`Investigation ${i+1}`,title=lab.title||lab.name||caseName,desc=lab.description||lab.objective||`Investigate ${caseName.toLowerCase()} using the assigned isolated target and lab-specific tools.`,progress=v15Progress(module,lab),diff=String(meta.diff||lab.difficulty||'Practical'),hay=`${title} ${desc} ${caseName} ${pack.skills.join(' ')}`.toLowerCase();if(V15.query&&!hay.includes(V15.query))return '';if(V15.difficulty!=='all'&&!diff.toLowerCase().includes(V15.difficulty))return '';const status=progress.progress>=100?'Completed':progress.progress>0?'Resume':'Not Started';return `<article class="v15-card"><div class="v15-cardtop"><span>CASE ${String(i+1).padStart(2,'0')}</span><span class="v14-diff ${diff.toLowerCase().replace(/\s+/g,'-')}">${v17e(diff)}</span></div><div class="v15-cardbody"><small>${v17e(caseName)}</small><h3>${v17e(title)}</h3><p>${v17e(desc)}</p></div><div class="v15-cardmeta"><span><b>${meta.mins}</b> min</span><span><b>${meta.tasks}</b> tasks</span><span><b>${meta.xp}</b> XP</span></div><div class="v15-pbar"><div><span>${status}</span><b>${progress.progress}%</b></div><i><em style="width:${Math.min(100,progress.progress)}%"></em></i></div><button class="btn" onclick="v15StartLab('${v17e(lab.lab_id||lab.id||'')}',${i})">${progress.progress>0&&progress.progress<100?'Resume Lab':'Open Lab'} →</button></article>`}).join('');document.getElementById('v15Cards').innerHTML=`<div class="v15-grid">${rows||'<div class="card"><h3>No matching labs</h3><p>Change the search or difficulty filter.</p></div>'}</div>`};
(function(){if(document.getElementById('v17Css'))return;const e=document.createElement('style');e.id='v17Css';e.textContent=`.v17-lab{display:grid;gap:16px}.v17-head{display:flex;justify-content:space-between;gap:20px}.v17-head h2{margin:12px 0 6px}.v17-status{display:flex;align-items:center;gap:7px;font-weight:800}.v17-status i{width:9px;height:9px;border-radius:50%;background:#22c55e}.v17-net{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.v17-net>div{padding:14px;border:1px solid var(--border);border-radius:11px;background:var(--card)}.v17-net small{display:block;color:var(--muted);font-size:.65rem;font-weight:800;letter-spacing:.07em}.v17-net b{display:block;margin-top:5px}.v17-grid{display:grid;grid-template-columns:.85fr 1.15fr;gap:16px}.v17-tasks{display:grid;gap:9px;padding-left:21px}.v17-walk{display:grid;gap:9px}.v17-walk article{display:grid;grid-template-columns:32px 1fr;gap:10px;padding:11px;border:1px solid var(--border);border-radius:9px}.v17-walk article>span{width:28px;height:28px;display:grid;place-items:center;border-radius:7px;background:rgba(37,99,235,.1);color:var(--accent);font-size:.68rem;font-weight:800}.v17-walk p{margin:4px 0;color:var(--muted)}.v17-termhead{display:flex;justify-content:space-between;align-items:center}.v17-quick{display:flex;gap:6px;flex-wrap:wrap;margin:12px 0}.v17-cmd{border:1px solid var(--border);border-radius:7px;background:var(--bg);color:var(--text);padding:6px 9px;cursor:pointer}.v17-command{margin-top:10px;align-items:center}.v17-command>span{font-family:monospace;font-weight:700}.v17-command input{flex:1}.v15-case-tags{display:none!important}@media(max-width:900px){.v17-net{grid-template-columns:repeat(2,1fr)}.v17-grid{grid-template-columns:1fr}}`;document.head.appendChild(e)})();

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 18.0
Description: CyberLab practical workspace rendering patch.
Fixes object rendering for network/walkthrough data and synchronizes live
backend task/progress state after CyberBox commands.
============================================================ */
function v18text(v,fallback='—'){
 if(v==null||v==='')return fallback;
 if(typeof v==='string'||typeof v==='number'||typeof v==='boolean')return String(v);
 if(Array.isArray(v))return v.map(x=>v18text(x,'')).filter(Boolean).join(' · ')||fallback;
 if(typeof v==='object')return v.scope||v.name||v.label||v.title||v.description||v.text||v.instruction||v.guidance||v.value||fallback;
 return fallback;
}
function v17meta(){const s=v17obj(V17.session),n=v17obj(s.network);return {target:v18text(s.target_ip||s.target?.ip||s.target,'Assigned after session start'),analyst:v18text(s.analyst_ip||s.kali_ip||s.client_ip||n.analyst_ip,'10.13.x.10'),gateway:v18text(s.gateway||s.gateway_ip||n.gateway,'10.13.x.1'),network:v18text(s.network_summary||n.scope||s.scope||s.network,'CyberLab Private Range'),status:v18text(s.status,'RUNNING')}}
function v17renderWalk(){const w=v17walk();if(!w.length)return '<p class="muted">No walkthrough hint is exposed for this lab. Use the objectives and the lab-specific command list.</p>';return `<div class="v17-walk">${w.map((x,i)=>{const o=typeof x==='object'?x:{hint:x};const title=o.title||o.step||`Hint ${i+1}`,hint=o.instruction||o.hint||o.text||o.description||o.guidance||'Follow the current investigation objective.',cmd=o.command||o.try||'';return `<article><span>${String(i+1).padStart(2,'0')}</span><div><b>${v17e(title)}</b><p>${v17e(hint)}</p>${cmd?`<small>Try: <code>${v17e(cmd)}</code></small>`:''}</div></article>`}).join('')}</div>`}
window.v17RunCommand=async()=>{const input=document.getElementById('v17Command'),term=document.getElementById('v17Terminal'),command=input?.value.trim();if(!command||!v17sid())return;input.value='';term.textContent+=`\n${v17prompt()} ${command}\n`;try{const d=await m11api('/api/labs/command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:v17sid(),command})});const output=d.output||d.message||d.result||JSON.stringify(d,null,2);term.textContent+=`${output}\n`;V17.session={...V17.session,...d,network:V17.session?.network};if(d.target_ip)V17.session.target_ip=d.target_ip;if(d.available_commands)V17.session.available_commands=d.available_commands;if(d.commands)V17.session.commands=d.commands;term.scrollTop=term.scrollHeight}catch(e){term.textContent+=`[error] ${e.message}\n`;term.scrollTop=term.scrollHeight}};

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 19.0
Description: Advanced frontend integration for XAI, evidence correlation,
Case Engine, investigation coverage and report-ready case metadata.
============================================================ */
function v19Array(value){return Array.isArray(value)?value:[]}
function v19Object(value){return value&&typeof value==='object'&&!Array.isArray(value)?value:{}}
function v19EvidenceRows(items,emptyText){const rows=v19Array(items);if(!rows.length)return `<tr><td colspan="4" class="muted">${esc(emptyText)}</td></tr>`;return rows.slice(0,12).map(item=>{const x=v19Object(item);return `<tr><td>${esc(x.source||x.category||'Evidence')}</td><td>${esc(x.finding||x.indicator||x.title||x.description||'—')}</td><td>${esc(x.severity||x.direction||'—')}</td><td>${esc(x.confidence??x.reliability??'—')}</td></tr>`}).join('')}
function v19XaiRows(xai){const x=v19Object(xai),rows=v19Array(x.top_features||x.top_contributors||x.feature_contributions||x.contributions);if(!rows.length)return '<tr><td colspan="3" class="muted">No model-attribution details were returned.</td></tr>';return rows.slice(0,10).map(item=>{const f=v19Object(item);return `<tr><td>${esc(f.label||f.feature||f.name||'Feature')}</td><td>${esc(f.value??f.feature_value??'—')}</td><td>${esc(f.contribution??f.importance??f.shap_value??f.score??'—')}</td></tr>`}).join('')}
function v19CaseCard(c){c=v19Object(c);if(!Object.keys(c).length)return '';const id=String(c.case_id||c.id||'');const openLink=id?`<a class="button" href="/advanced.html?case_id=${encodeURIComponent(id)}#copilot">Open this case in SOC Copilot</a>`:'';return `<div class="card" style="margin-top:16px"><h3>📁 Investigation Case</h3><div class="kv"><div>Case ID</div><div><code>${esc(id||'Unavailable')}</code></div><div>Status</div><div>${esc(c.status||'Unavailable')}</div><div>Severity</div><div>${esc(c.severity||'Unavailable')}</div><div>Evidence Fingerprint</div><div><code>${esc(c.evidence_fingerprint||c.fingerprint||'Unavailable')}</code></div></div>${openLink}</div>`}
function v19CorrelationCard(c){c=v19Object(c);if(!Object.keys(c).length)return '';const supporting=c.supporting_evidence||c.supporting||[],conflicting=c.conflicting_evidence||c.conflicting||[],gaps=c.evidence_gaps||c.gaps||[];return `<div class="card" style="margin-top:16px"><h3>🧩 Multi-Source Evidence Correlation</h3><div class="kv"><div>Confidence</div><div>${esc(c.confidence??c.correlation_confidence??'Unavailable')}</div><div>Coverage</div><div>${esc(c.coverage?.score??c.coverage??'Unavailable')}</div><div>Correlation State</div><div>${esc(c.correlation_state||c.state||'Unavailable')}</div><div>Evidence Fingerprint</div><div><code>${esc(c.evidence_fingerprint||'Unavailable')}</code></div></div><h4>Supporting Evidence</h4><table class="table"><tr><th>Source</th><th>Finding</th><th>Severity</th><th>Confidence</th></tr>${v19EvidenceRows(supporting,'No supporting evidence returned.')}</table><h4>Conflicting / Reducing Context</h4><table class="table"><tr><th>Source</th><th>Finding</th><th>Severity</th><th>Confidence</th></tr>${v19EvidenceRows(conflicting,'No conflicting evidence returned.')}</table><h4>Evidence Gaps</h4>${v19Array(gaps).length?`<ul>${v19Array(gaps).map(g=>`<li>${esc(typeof g==='object'?(g.finding||g.source||g.description||JSON.stringify(g)):g)}</li>`).join('')}</ul>`:'<p class="muted">No evidence gaps reported.</p>'}</div>`}
function v19XaiCard(x){x=v19Object(x);if(!Object.keys(x).length)return '';return `<div class="card" style="margin-top:16px"><h3>🧠 Explainable AI (XAI)</h3><p class="muted">${esc(x.explanation||x.narrative||x.method||'Model-attribution evidence returned by the backend.')}</p><table class="table"><tr><th>Feature</th><th>Observed Value</th><th>Contribution</th></tr>${v19XaiRows(x)}</table></div>`}
function v19AppendAdvancedAnalysis(data){const box=document.getElementById('analysis');if(!box)return;const correlation=data.evidence_correlation||data.correlation||data.correlation_summary||{},caseData=data.case||data.investigation_case||data.case_summary||{},xai=data.xai||data.explainability||data.model_explanation||data.machine_learning?.xai||{};const html=v19CaseCard(caseData)+v19CorrelationCard(correlation)+v19XaiCard(xai);if(html)box.insertAdjacentHTML('beforeend',html)}
const v19AnalyzeUrlBase=analyzeUrl;
analyzeUrl=async function(event){const box=document.getElementById('analysis');if(!event||!box)return v19AnalyzeUrlBase(event);event.preventDefault();cyberLabLockAnalysisSubmit(event,true);const url=document.getElementById('urlInput')?.value?.trim();if(!url)return cyberLabLockAnalysisSubmit(event,false);box.innerHTML='<div class="card"><h3>🔄 Investigation Running...</h3><p>Correlating URL, OSINT, RDAP, SSL/TLS, threat intelligence, ML, XAI and case evidence...</p></div>';try{const data=await cyberLabFetchAnalysis(url,{});const realFetch=window.fetch;window.fetch=async()=>({ok:true,status:200,json:async()=>data});try{await v19AnalyzeUrlBase({preventDefault(){},currentTarget:event?.currentTarget,target:event?.target})}finally{window.fetch=realFetch}v19AppendAdvancedAnalysis(data)}catch(error){box.innerHTML=`<div class="clue bad"><b>Analysis failed.</b><br>${esc(error.message)}</div>`}finally{cyberLabLockAnalysisSubmit(event,false)}};

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 20.0
Description: Learning-Path-matched practical lab catalog and professional
single-question Final Cyber Challenge with stacked answer cards.
============================================================ */
function v20LabProgress(module,lab){return v15Progress(module,lab)}
v15RenderCards=function(){
 const module=V15.module,labs=v15LabsFor(module),pack=V15_LAB_FEATURES[module]||V15_LAB_FEATURES.phishing;
 const rows=labs.map((lab,i)=>{
  const meta=m13LabMeta(lab,i),caseName=pack.cases[i]||lab.title||`Investigation ${i+1}`;
  const title=lab.title||lab.name||caseName;
  const desc=lab.description||lab.objective||`Investigate ${caseName.toLowerCase()} using the assigned isolated target and lab-specific tools.`;
  const progress=v20LabProgress(module,lab),diff=String(meta.diff||lab.difficulty||'Practical');
  const hay=`${title} ${desc} ${caseName} ${pack.skills.join(' ')}`.toLowerCase();
  if(V15.query&&!hay.includes(V15.query))return '';
  if(V15.difficulty!=='all'&&!diff.toLowerCase().includes(V15.difficulty))return '';
  const status=progress.progress>=100?'Complete':progress.progress>0?'In progress':'Not started';
  const action=progress.progress>0&&progress.progress<100?'Resume Lab →':progress.progress>=100?'Re-enter Lab →':'Start Lab →';
  return `<article class="arena-room-card v20-lab-card">
   <div class="row v20-lab-top"><span class="badge">CASE ${String(i+1).padStart(2,'0')}</span><span class="arena-chip">${v17e(diff)}</span></div>
   <div class="v20-case-label">${v17e(caseName)}</div>
   <h3>${v17e(title)}</h3>
   <p class="muted">${v17e(desc)}</p>
   <div class="v20-lab-stats"><span>${meta.mins} min</span><span>${meta.tasks} tasks</span><span>${meta.xp} XP</span></div>
   <div class="arena-progress-track"><div class="arena-progress-fill" style="width:${Math.min(100,progress.progress)}%"></div></div>
   <div class="room-footer"><span>${status} · ${progress.progress}%</span><button class="btn" onclick="v15StartLab('${v17e(lab.lab_id||lab.id||'')}',${i})">${action}</button></div>
  </article>`;
 }).join('');
 document.getElementById('v15Cards').innerHTML=`<div class="arena-path v20-lab-grid">${rows||'<div class="card"><h3>No matching labs</h3><p>Change the search or difficulty filter.</p></div>'}</div>`;
};

const V20_QUIZ={index:0,answers:{}};
function v20QuizProgress(){return Math.round((V20_QUIZ.index/quiz.length)*100)}
function v20RenderQuestion(){
 const host=document.getElementById('v20QuizStage');if(!host)return;
 const i=V20_QUIZ.index,q=quiz[i],selected=V20_QUIZ.answers[i];
 host.innerHTML=`<section class="v20-question-card">
  <div class="v20-question-head"><span>QUESTION ${i+1} OF ${quiz.length}</span><b>${Math.round(((i+1)/quiz.length)*100)}%</b></div>
  <div class="v20-question-progress"><i style="width:${((i+1)/quiz.length)*100}%"></i></div>
  <h2>${v17e(q[0])}</h2>
  <div class="v20-options">${q[1].map((a,j)=>`<button type="button" class="v20-option ${selected===j?'selected':''}" onclick="v20SelectAnswer(${j})"><span class="v20-letter">${String.fromCharCode(65+j)}</span><span>${v17e(a)}</span><i>✓</i></button>`).join('')}</div>
  <div class="v20-quiz-actions"><button type="button" class="btn secondary" onclick="v20Previous()" ${i===0?'disabled':''}>← Previous</button><button type="button" class="btn" onclick="${i===quiz.length-1?'v20FinishQuiz()':'v20Next()'}" ${selected===undefined?'disabled':''}>${i===quiz.length-1?'Submit Final Exam':'Next Question →'}</button></div>
 </section>`;
}
window.v20SelectAnswer=j=>{V20_QUIZ.answers[V20_QUIZ.index]=j;v20RenderQuestion()};
window.v20Next=()=>{if(V20_QUIZ.answers[V20_QUIZ.index]===undefined)return;if(V20_QUIZ.index<quiz.length-1)V20_QUIZ.index++;v20RenderQuestion()};
window.v20Previous=()=>{if(V20_QUIZ.index>0)V20_QUIZ.index--;v20RenderQuestion()};
window.v20FinishQuiz=()=>{
 if(Object.keys(V20_QUIZ.answers).length<quiz.length)return;
 let score=0;quiz.forEach((q,i)=>{if(Number(V20_QUIZ.answers[i])===Number(q[2]))score++});
 const pct=Math.round(score/quiz.length*100);S.quizScore=`${pct}%`;localStorage.setItem('quizScore',S.quizScore);
 const result=document.getElementById('v20QuizResult');
 if(result)result.innerHTML=`<div class="v20-result"><span>FINAL SCORE</span><strong>${score}/${quiz.length}</strong><b>${pct}%</b><p>${pct>=70?'Assessment completed successfully.':'Review the learning rooms and try the assessment again.'}</p><button class="btn" onclick="renderQuiz()">Retake Final Exam</button></div>`;
 const stage=document.getElementById('v20QuizStage');if(stage)stage.classList.add('hidden');
};
renderQuiz=function(){
 setTitle('Final Cyber Challenge','Complete the professional 10-question defensive security assessment.');
 V20_QUIZ.index=0;V20_QUIZ.answers={};
 document.getElementById('content').innerHTML=`<div class="v20-exam">
  <header class="v20-exam-hero"><div><span class="v7-eyebrow">FINAL ASSESSMENT</span><h2>Final Cyber Challenge</h2><p>One question at a time. Select the strongest defensive answer and continue.</p></div><div class="v20-exam-meta"><span>10 Questions</span><span>Mixed Skills</span><span>300 XP</span></div></header>
  <main id="v20QuizStage"></main><div id="v20QuizResult"></div>
 </div>`;v20RenderQuestion();
};
if(typeof renderers!=='undefined')renderers.quiz=renderQuiz;

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 21.0
Description: Adds frontend support for relationship_engine output,
case graph fingerprints, relationship summaries, and graph verification.
============================================================ */
function v21Obj(v){return v&&typeof v==='object'&&!Array.isArray(v)?v:{}}
function v21Arr(v){return Array.isArray(v)?v:[]}
function v21Graph(data){return v21Obj(data.relationship_graph||data.relationships||data.graph)}
function v21GraphNodeLabel(node){const n=v21Obj(node);return n.label||n.name||n.value||n.id||n.node_id||'Node'}
function v21GraphNodeType(node){const n=v21Obj(node);return n.type||n.node_type||n.category||'evidence'}
function v21GraphEdgeLabel(edge){const e=v21Obj(edge);return e.relation||e.type||e.label||'related_to'}
function v21GraphId(node){const n=v21Obj(node);return String(n.id||n.node_id||n.key||v21GraphNodeLabel(n))}
function v21RelationshipCard(data){
 const graph=v21Graph(data),nodes=v21Arr(graph.nodes),edges=v21Arr(graph.edges);
 const caseData=v21Obj(data.case||data.case_summary||data.investigation_case);
 const summary=v21Obj(graph.summary||data.correlation_summary?.relationship_summary);
 const available=nodes.length>0||edges.length>0||graph.available===true;
 if(!available)return `<div class="card" style="margin-top:16px"><h3>🕸 OSINT Relationship Graph</h3><p class="muted">Relationship evidence is unavailable for this investigation.</p></div>`;
 const degree={};edges.forEach(e=>{const x=v21Obj(e),a=String(x.source||x.from||''),b=String(x.target||x.to||'');if(a)degree[a]=(degree[a]||0)+1;if(b)degree[b]=(degree[b]||0)+1});
 const top=[...nodes].sort((a,b)=>(degree[v21GraphId(b)]||0)-(degree[v21GraphId(a)]||0)).slice(0,12);
 const nodeHtml=top.map(n=>`<div class="v21-node"><span>${esc(v21GraphNodeType(n))}</span><b>${esc(v21GraphNodeLabel(n))}</b><small>${degree[v21GraphId(n)]||0} connections</small></div>`).join('');
 const edgeHtml=edges.slice(0,18).map(e=>{const x=v21Obj(e);return `<tr><td>${esc(x.source||x.from||'—')}</td><td><span class="badge">${esc(v21GraphEdgeLabel(x))}</span></td><td>${esc(x.target||x.to||'—')}</td></tr>`}).join('');
 return `<section class="card v21-relationship" style="margin-top:16px">
  <div class="v21-rel-head"><div><span class="v7-eyebrow">PASSIVE OSINT CORRELATION</span><h3>🕸 OSINT Relationship Graph</h3><p class="muted">Evidence-backed relationships returned by the backend. Missing evidence is not treated as benign.</p></div><div class="v21-rel-stats"><div><b>${nodes.length}</b><span>Nodes</span></div><div><b>${edges.length}</b><span>Edges</span></div></div></div>
  <div class="kv"><div>Graph Fingerprint</div><div><code>${esc(graph.graph_fingerprint||caseData.graph_fingerprint||'Unavailable')}</code></div><div>Graph Status</div><div>${esc(graph.status||'Available')}</div><div>Schema</div><div>${esc(graph.schema_version||graph.graph_schema_version||'1.0')}</div></div>
  <h4>Most Connected Evidence</h4><div class="v21-node-grid">${nodeHtml||'<p class="muted">No graph nodes returned.</p>'}</div>
  <h4>Observed Relationships</h4><div class="v21-table-wrap"><table class="table"><tr><th>Source</th><th>Relationship</th><th>Target</th></tr>${edgeHtml||'<tr><td colspan="3" class="muted">No graph edges returned.</td></tr>'}</table></div>
 </section>`;
}
async function v21VerifyGraph(caseId,button){
 if(!caseId)return toast('Case ID unavailable');
 const old=button?.textContent;if(button){button.disabled=true;button.textContent='Verifying...'}
 try{
  const r=await fetch(`/api/cases/${encodeURIComponent(caseId)}/relationships/verify`);
  const d=await r.json();if(!r.ok)throw new Error(d.detail||'Verification failed');
  toast(d.valid===true?'Relationship graph verified':'Graph verification reported an issue');
 }catch(e){toast(e.message||'Graph verification failed')}
 finally{if(button){button.disabled=false;button.textContent=old}}
}
function v21CaseActions(data){
 const c=v21Obj(data.case||data.case_summary||data.investigation_case),id=c.case_id||c.id;
 if(!id)return '';
 return `<div class="card v21-case-actions" style="margin-top:16px"><h3>🔐 Case Integrity</h3><div class="row"><button type="button" class="btn secondary" onclick="v21VerifyGraph('${String(id).replace(/'/g,"\\'")}',this)">Verify Relationship Graph</button><span class="muted">Case: <code>${esc(id)}</code></span></div></div>`;
}
function v21AppendRelationship(data){
 const box=document.getElementById('analysis');if(!box)return;
 box.querySelectorAll('.v21-relationship,.v21-case-actions').forEach(x=>x.remove());
 box.insertAdjacentHTML('beforeend',v21RelationshipCard(data)+v21CaseActions(data));
}
window.v21VerifyGraph=v21VerifyGraph;
const v21AnalyzeUrlBase=analyzeUrl;
analyzeUrl=async function(event){
 const box=document.getElementById('analysis');
 if(!event||!box)return v21AnalyzeUrlBase(event);
 event.preventDefault();
 cyberLabLockAnalysisSubmit(event,true);
 const url=document.getElementById('urlInput')?.value?.trim();if(!url)return;
 box.innerHTML='<div class="card"><h3>🔄 Investigation Running...</h3><p>Analyzing URL, OSINT, RDAP, SSL/TLS, threat intelligence, ML, XAI, evidence correlation and relationship graph...</p></div>';
 try{
  const data=await cyberLabFetchAnalysis(url,{});
  const realFetch=window.fetch;window.fetch=async()=>({ok:true,status:200,json:async()=>data});
  try{await v21AnalyzeUrlBase({preventDefault(){},currentTarget:event?.currentTarget,target:event?.target})}finally{window.fetch=realFetch}
  v21AppendRelationship(data);
 }catch(error){box.innerHTML=`<div class="clue bad"><b>Analysis failed.</b><br>${esc(error.message)}</div>`}
 finally{cyberLabLockAnalysisSubmit(event,false)}
};
(function(){
 if(document.getElementById('v21RelationshipCss'))return;
 const e=document.createElement('style');e.id='v21RelationshipCss';
 e.textContent=`.v21-rel-head{display:flex;justify-content:space-between;gap:18px;align-items:flex-start}.v21-rel-head h3{margin:6px 0}.v21-rel-stats{display:flex;gap:10px}.v21-rel-stats>div{min-width:84px;padding:12px;border:1px solid var(--border);border-radius:12px;text-align:center}.v21-rel-stats b{display:block;font-size:24px}.v21-rel-stats span,.v21-node small{color:var(--muted,#64748b);font-size:12px}.v21-node-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin:10px 0 18px}.v21-node{border:1px solid var(--border);border-radius:12px;padding:12px;display:grid;gap:5px}.v21-node>span{text-transform:uppercase;font-size:10px;letter-spacing:.08em;color:var(--muted,#64748b)}.v21-node b{overflow-wrap:anywhere}.v21-table-wrap{overflow:auto}.v21-case-actions .row{align-items:center}@media(max-width:720px){.v21-rel-head{display:block}.v21-rel-stats{margin-top:12px}.v21-rel-stats>div{flex:1}}`;
 document.head.appendChild(e);
})();

/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 22.0
Description: Professional page-shell refinement and removal of the redundant workspace status strip.
============================================================ */
function v22RemoveWorkspaceStrip(){
 document.querySelectorAll('section').forEach(section=>{
  const text=(section.textContent||'').replace(/\s+/g,' ').trim();
  if(text.includes('Learning Workspace')&&text.includes('Local Safe Cyber Range')&&text.includes('Guided Defensive Training'))section.remove();
 });
}
function v22PolishPage(){
 v22RemoveWorkspaceStrip();
 document.body.classList.add('cyberlab-v22');
 const content=document.getElementById('content');
 if(content)content.classList.add('v22-content');
}
const v22ShowBase=show;
show=function(view){const r=v22ShowBase(view);requestAnimationFrame(v22PolishPage);return r};
document.addEventListener('DOMContentLoaded',()=>{v22PolishPage();setTimeout(v22PolishPage,50)});


/* ============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
Version: 23.0 Advanced Phishing Investigation Center
Description: Adds Email Forensics, Brand Guard and Campaign Correlation workspace to Phishing.
============================================================ */
function v23PhishingCenter(){
 const c=document.getElementById('content');if(!c||document.getElementById('v23PhishingCenter'))return;
 c.insertAdjacentHTML('beforeend',`<section id="v23PhishingCenter" class="v23-phish card"><div class="v23-head"><div><span class="badge">ADVANCED PHISHING v23</span><h2>Phishing Investigation Center</h2><p class="muted">Evidence-first email forensics, brand-lookalike triage and cross-sample campaign correlation.</p></div><div class="v23-chip">SOC WORKSPACE</div></div><div class="v23-tabs"><button class="primary" data-v23="email">Email Forensics</button><button data-v23="brand">Brand Guard</button><button data-v23="campaign">Campaign Correlation</button></div><div id="v23Panel"></div></section>`);
 document.querySelectorAll('[data-v23]').forEach(b=>b.onclick=()=>v23Panel(b.dataset.v23));v23Panel('email');
}
function v23Panel(mode){
 const p=document.getElementById('v23Panel');if(!p)return;document.querySelectorAll('[data-v23]').forEach(b=>b.classList.toggle('primary',b.dataset.v23===mode));
 if(mode==='email')p.innerHTML=`<div class="v23-grid"><div><h3>Email / Header Evidence</h3><textarea id="v23Email" rows="12" placeholder="Paste a raw .eml message or complete email headers/body here..."></textarea><button class="primary" onclick="v23EmailAnalyze()">Analyze Email Evidence</button></div><div id="v23Result" class="v23-result"><b>Investigation output</b><p class="muted">No evidence analyzed yet.</p></div></div>`;
 if(mode==='brand')p.innerHTML=`<div class="v23-grid"><div><h3>Typosquatting & Brand-Lookalike Triage</h3><input id="v23Target" placeholder="https://suspicious-domain.example"><input id="v23Brand" placeholder="Claimed brand (optional)"><button class="primary" onclick="v23BrandAnalyze()">Analyze Identity Signals</button></div><div id="v23Result" class="v23-result"><b>Brand evidence</b><p class="muted">Similarity is triage evidence, not proof of impersonation.</p></div></div>`;
 if(mode==='campaign')p.innerHTML=`<div class="v23-grid"><div><h3>Campaign Correlation</h3><textarea id="v23Samples" rows="12" placeholder='Paste JSON array of 2+ investigation samples'></textarea><button class="primary" onclick="v23CampaignAnalyze()">Correlate Evidence</button></div><div id="v23Result" class="v23-result"><b>Cross-sample evidence</b><p class="muted">Find shared IP, nameserver, mail server, registrar, certificate and email-domain evidence.</p></div></div>`;
}
function v23Pretty(data){return `<pre class="v23-json">${esc(JSON.stringify(data,null,2))}</pre>`}
async function v23Post(url,body){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const d=await r.json();if(!r.ok)throw new Error(d.detail||'Request failed');return d}
async function v23EmailAnalyze(){const o=document.getElementById('v23Result');o.innerHTML='Analyzing supplied evidence...';try{o.innerHTML=v23Pretty(await v23Post('/api/phishing/email/analyze',{raw_email:document.getElementById('v23Email').value}))}catch(e){o.innerHTML=`<div class="clue bad">${esc(e.message)}</div>`}}
async function v23BrandAnalyze(){const o=document.getElementById('v23Result');o.innerHTML='Analyzing identity signals...';try{o.innerHTML=v23Pretty(await v23Post('/api/phishing/brand/analyze',{target:document.getElementById('v23Target').value,claimed_brand:document.getElementById('v23Brand').value||null}))}catch(e){o.innerHTML=`<div class="clue bad">${esc(e.message)}</div>`}}
async function v23CampaignAnalyze(){const o=document.getElementById('v23Result');try{const samples=JSON.parse(document.getElementById('v23Samples').value);o.innerHTML=v23Pretty(await v23Post('/api/phishing/campaign/correlate',{samples}))}catch(e){o.innerHTML=`<div class="clue bad">${esc(e.message)}</div>`}}
const v23PhishingBase=renderers.phishing;renderers.phishing=function(){const r=v23PhishingBase();requestAnimationFrame(v23PhishingCenter);return r};


/* v24 duplicate VM panel retired: use the unified tabs in index.html. */


// ============================================================
// CYBERLAB ATTACKBOX: separate opt-in simulated environment
// ============================================================
(() => {
  const $ = id => document.getElementById(id);
  const open=$('openAttackBox'), workspace=$('attackBoxWorkspace');
  if (!open || !workspace) return;
  const output=$('clabOutput'), input=$('clabInput'), status=$('clabStatus'), prompt=$('clabPrompt');
  let sid=null, cwd='/home/analyst', busy=false;
  const append = s => { output.textContent += String(s)+'\n'; output.scrollTop=output.scrollHeight; };
  const api=async(path,payload)=>{
    const response=await fetch('/api/attackbox/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    const data=await response.json();
    if(!response.ok) throw Error(data.detail || 'AttackBox request failed');
    return data;
  };
  const setState=()=>{status.textContent=sid?'READY':'OFFLINE';input.disabled=!sid||busy;prompt.textContent='analyst@attackbox:'+(cwd.startsWith('/home/analyst')?'~'+cwd.slice(13):cwd)+'$';};
  open.addEventListener('click',()=>{workspace.hidden=false;workspace.scrollIntoView({behavior:'smooth',block:'start'});});
  $('clabClose').addEventListener('click',()=>{workspace.hidden=true;});
  $('clabStart').addEventListener('click',async()=>{
    if(sid) return append('Session already running. Use Stop before starting a new session.');
    busy=true;setState();
    try {const d=await api('start',{});sid=d.session_id;cwd=d.cwd;output.textContent='CyberLab AttackBox initialized. Type help.\n';}
    catch(e){append('[error] '+e.message);}finally{busy=false;setState();input.focus();}
  });
  $('clabStop').addEventListener('click',async()=>{if(sid){try{await api('release',{session_id:sid});}catch(e){append('[error] '+e.message);}}sid=null;cwd='/home/analyst';append('Session stopped.');setState();});
  $('clabReset').addEventListener('click',async()=>{if(!sid)return append('Start AttackBox first.');try{const d=await api('command',{session_id:sid,command:'reset'});cwd=d.cwd;append(d.output);}catch(e){append('[error] '+e.message);}setState();});
  $('clabForm').addEventListener('submit',async e=>{e.preventDefault();if(!sid||busy)return;const command=input.value.trim();if(!command)return;input.value='';append(prompt.textContent+' '+command);busy=true;setState();try{const d=await api('command',{session_id:sid,command});cwd=d.cwd;if(command==='clear')output.textContent='';else append(d.output);}catch(err){append('[error] '+err.message);}finally{busy=false;setState();input.focus();}});
  setState();
})();

// ============================================================
// CYBERLAB AI — DYNAMIC CYBER RANGE (SCRIPT.JS INTEGRATION)
// Uses the FastAPI /api/range endpoints; no fabricated live data.
// ============================================================
(function(){
'use strict';
const R={catalog:[],session:null,filter:'all',query:'',selected:null,options:[],busy:false,timer:null,history:[],notes:{},experiment:null};
const KEY='cyberlab.range.session.v4',NOTES='cyberlab.range.notes.v4';
try{R.notes=JSON.parse(localStorage.getItem(NOTES)||'{}')}catch(_){R.notes={}}
const $=id=>document.getElementById(id);
const safe=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const message=(s,error=false)=>{const el=$('rangeMessage');if(el){el.textContent=s;el.style.color=error?'#dc2626':''}else if(error)console.warn(s)};
async function api(path,method='GET',payload){const ctrl=new AbortController();const timer=setTimeout(()=>ctrl.abort(),16000);try{const r=await fetch('/api/range'+path,{method,headers:{'Content-Type':'application/json'},body:payload===undefined?undefined:JSON.stringify(payload),signal:ctrl.signal,cache:'no-store'});let data;try{data=await r.json()}catch(_){data={}}if(!r.ok)throw Error(typeof data.detail==='string'?data.detail:`HTTP ${r.status}: ${r.status===404?'Range endpoint unavailable. Check backend/main.py and restart FastAPI.':'Request failed'}`);return data}finally{clearTimeout(timer)}}
function styles(){if($('rangeDynamicStyle'))return;const s=document.createElement('style');s.id='rangeDynamicStyle';s.textContent=`.cr-wrap{display:grid;gap:16px}.cr-toolbar,.cr-actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.cr-toolbar .input{flex:1;min-width:170px}.cr-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.cr-kpi{border:1px solid var(--border,#d8dee8);padding:15px;border-radius:12px}.cr-kpi b{display:block;font-size:1.55rem}.cr-event{padding:14px;border:1px solid var(--border,#d8dee8);border-radius:10px;margin:10px 0}.cr-event header{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap}.cr-event p{margin:8px 0}.cr-pill{display:inline-block;padding:3px 9px;border:1px solid var(--border,#d8dee8);border-radius:30px;font-size:12px}.cr-muted{opacity:.7}.cr-progress{height:9px;background:#9ca3af44;border-radius:30px;overflow:hidden}.cr-progress span{display:block;height:100%;background:#0ea5e9;transition:width .25s}.cr-panel{border:1px solid var(--border,#d8dee8);border-radius:12px;padding:16px;margin-top:12px}.cr-panel pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto}.cr-note{width:100%;min-height:80px;resize:vertical}.cr-two{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(260px,1fr);gap:16px}.cr-wrap button:disabled{opacity:.5;cursor:not-allowed}@media(max-width:850px){.cr-two{grid-template-columns:1fr}}`;document.head.appendChild(s)}
function shell(){styles();if(typeof setTitle==='function')setTitle('Advanced Dynamic Cyber Range','Live simulated incidents • forensic analysis • defensive experiments');const el=$('content');if(!el)return;el.innerHTML=`<div class="cr-wrap"><div class="card"><h2>Dynamic Cyber Range <span class="cr-pill">Isolated simulation</span></h2><p class="cr-muted">Select a scenario, investigate evidence, choose controls and measure simulated outcomes.</p><div class="cr-toolbar"><select class="input" id="rangeScenario"><option value="">Loading scenarios...</option></select><input class="input" id="rangeSeed" type="number" min="0" max="2147483647" placeholder="Optional reproducible seed"><button class="btn" id="rangeStart">Start Scenario</button><button class="btn secondary" id="rangeRefresh">Refresh</button><button class="btn secondary" id="rangeReset">Reset</button><button class="btn secondary" id="rangeExport">Export Report</button></div><p id="rangeMessage" role="status" aria-live="polite" class="cr-muted"></p></div><div id="rangeSession"></div></div>`;$('rangeStart').onclick=start;$('rangeRefresh').onclick=refresh;$('rangeReset').onclick=reset;$('rangeExport').onclick=exportReport;loadCatalog();try{const sid=sessionStorage.getItem(KEY);if(sid&&!R.session){R.session={session_id:sid};refresh()}}catch(_){}}
async function loadCatalog(){try{const d=await api('/catalog');R.catalog=Array.isArray(d.scenarios)?d.scenarios:[];const select=$('rangeScenario');if(!select)return;select.innerHTML='<option value="">Select scenario...</option>'+R.catalog.map(x=>`<option value="${safe(x.id)}">${safe(x.title)} · ${safe(x.difficulty)} · ${Number(x.events)||0} events</option>`).join('');message(`${R.catalog.length} scenarios available • ${safe(d.engine||'Simulation engine')}`)}catch(e){message(e.message,true)}}
async function start(){if(R.busy)return;const scenario=$('rangeScenario')?.value;if(!scenario)return message('Select a scenario first.',true);const seedText=$('rangeSeed')?.value.trim();const payload={scenario_id:scenario};if(seedText){const seed=Number(seedText);if(!Number.isSafeInteger(seed)||seed<0||seed>=2147483648)return message('Seed must be an integer from 0 to 2147483647.',true);payload.seed=seed}R.busy=true;try{if(R.session?.session_id){try{await api('/'+encodeURIComponent(R.session.session_id),'DELETE')}catch(_){}}R.session=await api('/start','POST',payload);R.selected=null;R.options=[];R.experiment=null;R.history=[];sessionStorage.setItem(KEY,R.session.session_id);draw();message('Scenario started. Inspect an event to begin.')}catch(e){message(e.message,true)}finally{R.busy=false}}
async function refresh(){if(!R.session?.session_id)return;try{R.session=await api('/'+encodeURIComponent(R.session.session_id)+'/status');if(S?.view==='range')draw()}catch(e){message(e.message,true);if(/404|not found|expired|unknown session/i.test(e.message)){R.session=null;sessionStorage.removeItem(KEY);draw()}}}
function draw(){const host=$('rangeSession');if(!host)return;if(!R.session){host.innerHTML='<div class="card"><h3>No active scenario</h3><p>Choose a scenario above to start an isolated simulation.</p></div>';return}const d=R.session,events=Array.isArray(d.events)?d.events:[],total=Number(d.total_events)||events.length;host.innerHTML=`<div class="cr-grid">${[['Scenario',d.title],['Risk',d.risk_level],['Score',`${d.score??0}/100`],['Investigated',`${d.inspected_count??0}/${total}`],['Contained',`${d.contained_count??0}/${total}`],['Open',d.unresolved_count??'—'],['Defense experiments',d.experiment_count??0]].map(([k,v])=>`<div class="cr-kpi"><small>${safe(k)}</small><b>${safe(v)}</b></div>`).join('')}</div><div class="card"><h3>${safe(d.title)}</h3><p>${safe(d.description)}</p><div class="cr-progress"><span style="width:${Math.max(0,Math.min(100,Number(d.progress)||0))}%"></span></div><small>${safe(d.progress??0)}% progress · Seed ${safe(d.seed??'—')} · ${safe(d.engine_version??'')}</small></div><div class="cr-two"><div class="card"><h3>Incident Queue</h3><div class="cr-toolbar"><input class="input" id="rangeSearch" placeholder="Search incidents" value="${safe(R.query)}"><select class="input" id="rangeFilter"><option value="all">All</option><option value="open">Open</option><option value="inspected">Inspected</option><option value="contained">Contained</option></select></div><div id="rangeEvents"></div></div><div class="card"><h3>Investigation Workspace</h3><div id="rangeDetail">Select an incident and inspect its evidence.</div><div class="cr-panel"><h3>Defense Experiment</h3><label>Response delay (0–120 s)<input id="rangeDelay" class="input" type="number" min="0" max="120" step="1" value="5"></label><label>Control effectiveness (0–1)<input id="rangeEffect" class="input" type="number" min="0" max="1" step="0.05" value="0.85"></label><label>Detection sensitivity (0–1)<input id="rangeSensitivity" class="input" type="number" min="0" max="1" step="0.05" value="0.6"></label><label>Simulation runs (1–30)<input id="rangeRepeats" class="input" type="number" min="1" max="30" value="10"></label><div class="cr-actions"><button class="btn" id="rangeExperiment">Run Experiment</button></div><div id="rangeExperimentResult"></div></div><div class="cr-panel"><h3>Analyst Casebook</h3><textarea class="input cr-note" id="rangeNotes" placeholder="Record findings for the selected event..."></textarea><button class="btn secondary" id="rangeSaveNotes">Save Notes</button></div></div></div>`;$('rangeSearch').oninput=e=>{R.query=e.target.value;eventsDraw()};$('rangeFilter').value=R.filter;$('rangeFilter').onchange=e=>{R.filter=e.target.value;eventsDraw()};$('rangeExperiment').onclick=experiment;$('rangeSaveNotes').onclick=saveNotes;eventsDraw();detailDraw();if(R.experiment)$('rangeExperimentResult').innerHTML='<pre>'+safe(JSON.stringify(R.experiment,null,2))+'</pre>'}
function eventId(e){return String(e.id??e.event_id??'')}
function eventsDraw(){const host=$('rangeEvents');if(!host)return;const query=R.query.toLowerCase(),list=(R.session?.events||[]).filter(e=>{const state=R.filter==='all'||(R.filter==='open'&&!e.contained)||(R.filter==='inspected'&&(e.inspected||e.investigated))||(R.filter==='contained'&&e.contained);return state&&JSON.stringify(e).toLowerCase().includes(query)});host.innerHTML=list.length?list.map(e=>{const id=eventId(e);return `<article class="cr-event"><header><b>${safe(e.title||e.name||id)}</b><span class="cr-pill">${safe(e.severity||e.category||'Incident')}</span></header><p class="cr-muted">${safe(e.description||e.summary||'Investigate available evidence')}</p><div class="cr-actions"><span class="cr-pill">${e.contained?'Contained':(e.inspected||e.investigated)?'Investigated':'Open'}</span><button class="btn secondary" data-range-id="${safe(id)}">${(e.inspected||e.investigated)?'Review':'Inspect'}</button></div></article>`}).join(''):'<p class="cr-muted">No incidents match your filters.</p>';host.querySelectorAll('[data-range-id]').forEach(btn=>btn.onclick=()=>inspect(btn.dataset.rangeId))}
async function inspect(id){if(!R.session)return;R.selected=id;try{const d=await api('/inspect','POST',{session_id:R.session.session_id,event_id:id});R.evidence=d;const o=await api('/'+encodeURIComponent(R.session.session_id)+'/events/'+encodeURIComponent(id)+'/options');R.options=Array.isArray(o.options)?o.options:[];await refresh();detailDraw()}catch(e){message(e.message,true)}}
function detailDraw(){const host=$('rangeDetail');if(!host)return;const id=R.selected,e=(R.session?.events||[]).find(x=>eventId(x)===id);if(!e){host.textContent='Select an incident to inspect evidence.';return}const detail=R.evidence||{};host.innerHTML=`<div class="cr-panel"><b>${safe(e.title||id)}</b><p>${safe(e.description||'')}</p><h4>Forensic evidence</h4><pre>${safe(JSON.stringify(detail,null,2))}</pre><label>Choose a defensive control<select id="rangeAction" class="input"><option value="">Select response...</option>${R.options.map(o=>`<option value="${safe(o)}">${safe(o)}</option>`).join('')}</select></label><div class="cr-actions"><button class="btn" id="rangeDecide" ${e.contained?'disabled':''}>Apply Decision</button><button class="btn secondary" id="rangeContain" ${e.contained?'disabled':''}>Contain Incident</button></div></div>`;$('rangeDecide').onclick=decide;$('rangeContain').onclick=contain;$('rangeNotes').value=R.notes[`${R.session.session_id}:${id}`]||''}
async function decide(){const action=$('rangeAction')?.value;if(!action)return message('Choose a defensive control first.',true);try{const d=await api('/decide','POST',{session_id:R.session.session_id,event_id:R.selected,action});message(d.message||'Decision recorded');await refresh();detailDraw()}catch(e){message(e.message,true)}}
async function contain(){if(!R.selected)return;try{const d=await api('/contain','POST',{session_id:R.session.session_id,event_id:R.selected});message(d.message||'Containment recorded');await refresh();detailDraw()}catch(e){message(e.message,true)}}
async function experiment(){const p={response_delay:Number($('rangeDelay').value),control_effectiveness:Number($('rangeEffect').value),detection_sensitivity:Number($('rangeSensitivity').value)},repeats=Number($('rangeRepeats').value);if(!Number.isInteger(repeats)||repeats<1||repeats>30||p.response_delay<0||p.response_delay>120||p.control_effectiveness<0||p.control_effectiveness>1||p.detection_sensitivity<0||p.detection_sensitivity>1||Object.values(p).some(v=>!Number.isFinite(v)))return message('Check experiment parameter ranges.',true);const btn=$('rangeExperiment');btn.disabled=true;try{R.experiment=await api('/experiment','POST',{session_id:R.session.session_id,parameters:p,repeats});R.history.push({timestamp:new Date().toISOString(),parameters:p,repeats,result:R.experiment});$('rangeExperimentResult').innerHTML='<pre>'+safe(JSON.stringify(R.experiment,null,2))+'</pre>';message('Defense experiment complete.');await refresh()}catch(e){message(e.message,true)}finally{const current=$('rangeExperiment');if(current)current.disabled=false}}
function saveNotes(){if(!R.selected)return message('Inspect an incident first.',true);R.notes[`${R.session.session_id}:${R.selected}`]=$('rangeNotes').value;try{localStorage.setItem(NOTES,JSON.stringify(R.notes));message('Casebook notes saved locally.')}catch(e){message('Browser storage unavailable.',true)}}
async function reset(){if(!R.session)return;try{R.session=await api('/'+encodeURIComponent(R.session.session_id)+'/reset','POST');R.selected=null;R.evidence=null;R.options=[];R.experiment=null;draw();message('Scenario reset.')}catch(e){message(e.message,true)}}
function download(name,data){const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)}
async function exportReport(){if(!R.session)return message('Start a scenario first.',true);try{const sid=encodeURIComponent(R.session.session_id),[report,graph,recommendations]=await Promise.all([api('/'+sid+'/report'),api('/'+sid+'/graph'),api('/'+sid+'/recommendations')]);download('cyberlab-range-'+R.session.scenario_id+'-report.json',{report,graph,recommendations,experiments:R.history,notes:Object.fromEntries(Object.entries(R.notes).filter(([k])=>k.startsWith(R.session.session_id+':')))});message('Report exported as JSON.')}catch(e){message(e.message,true)}}
const apply=()=>{if(typeof views==='undefined'||typeof renderers==='undefined')return;if(!views.some(v=>v[0]==='range'))views.push(['range','Dynamic Cyber Range','12']);renderers.range=shell;if(typeof nav==='function')nav()};
apply();window.addEventListener('DOMContentLoaded',apply);window.addEventListener('pagehide',()=>{if(R.timer)clearInterval(R.timer)});R.timer=setInterval(()=>{if(typeof S!=='undefined'&&S.view==='range'&&R.session?.session_id&&!R.busy)refresh()},12000);
window.CyberLabRange={open:()=>typeof show==='function'&&show('range'),refresh:()=>refresh()};
})();


// Mini-SIEM module integration
(function(){
  if (typeof views !== "undefined" && !views.some(x=>x[0]==="siem")) views.push(["siem","Mini-SIEM & Threat Hunting","13"]);
  if (typeof renderers !== "undefined") renderers.siem = function(){ if(window.CyberLabSIEM) window.CyberLabSIEM.render(); };
  if (typeof nav === "function") nav();
})();

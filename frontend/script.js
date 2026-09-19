/*
============================================================
File Name: script.js
Project: AI-Powered Cybersecurity Simulator with
         OSINT-Based Phishing Detection

Description:
Controls the complete frontend including cybersecurity
simulations, real passive AI/OSINT phishing investigation,
ML prediction, evidence correlation, backend AI Lab Coach,
Learn → Lab → Tasks → Flag → XP progression, quiz,
progress tracking and certificate generation.
============================================================
*/


// ============================================================
// GLOBAL STATE
// ============================================================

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

    ['dashboard', '🏠 Dashboard'],

    ['phishing', '📧 Phishing Simulator'],

    ['investigator', '🔎 AI Phishing Investigator'],

    ['xss', '💻 XSS Simulator'],

    ['sqli', '🗄 SQL Injection'],

    ['password', '🔑 Password Strength'],

    ['malware', '🦠 Malware Demo'],

    ['virus', '🧬 Virus Visualizer'],

    ['ransomware', '🔒 Ransomware Demo'],

    ['social', '🧠 Social Engineering'],

    ['weak', '🔐 Weak Passwords'],

    ['leakage', '💧 Data Leakage'],

    ['quiz', '🎓 Final Quiz']

];


// ============================================================
// PHISHING EMAIL DATA
// ============================================================

const emails = [

    {
        cat: 'Banking',

        from:
            'security@accounts-bank-alert.example',

        sub:
            'URGENT: Account suspended',

        body:
            'Dear Customer, unusual activity was detected. Verify your account within 2 hours using the secure link below.',

        link:
            'http://bank-verify-login.example/account',

        phish: true,

        why:
            'Urgency, generic greeting, unrelated domain, credential request.'
    },

    {
        cat: 'Banking',

        from:
            'alerts@bank.example',

        sub:
            'Monthly statement available',

        body:
            'Your monthly statement is available in the official mobile app. We will never ask for your password by email.',

        link:
            'No external link',

        phish: false,

        why:
            'No credential request and directs user to the official app.'
    },

    {
        cat: 'Technology',

        from:
            'it-helpdesk@company-support.example',

        sub:
            'Password expires in 15 minutes',

        body:
            'Click immediately and enter your company password to keep access.',

        link:
            'http://company-login-reset.example',

        phish: true,

        why:
            'Extreme urgency and direct password collection request.'
    },

    {
        cat: 'Technology',

        from:
            'no-reply@updates.example',

        sub:
            'Security update notice',

        body:
            'A software update is available. Open your installed application and use Help > Check for Updates.',

        link:
            'No link',

        phish: false,

        why:
            'Uses an in-app update path and does not request credentials.'
    },

    {
        cat: 'Work',

        from:
            'ceo.office@external-mail.example',

        sub:
            'Confidential gift card request',

        body:
            'I am in a meeting. Buy gift cards now and send the codes. Do not call me.',

        link:
            'No link',

        phish: true,

        why:
            'Authority pressure, secrecy, unusual payment request.'
    },

    {
        cat: 'Work',

        from:
            'hr@company.example',

        sub:
            'Holiday calendar',

        body:
            'The updated holiday calendar is attached in the internal employee portal.',

        link:
            'https://intranet.company.example',

        phish: false,

        why:
            'Normal internal communication without urgent credential/payment demand.'
    },

    {
        cat: 'Delivery',

        from:
            'parcel-fee@delivery-update.example',

        sub:
            'Delivery failed - pay ₹25',

        body:
            'Your package is held. Pay a small redelivery fee now.',

        link:
            'http://delivery-pay-now.example',

        phish: true,

        why:
            'Unexpected fee and suspicious payment link.'
    },

    {
        cat: 'Delivery',

        from:
            'tracking@courier.example',

        sub:
            'Package delivered',

        body:
            'Your package was delivered. Track it from your courier account if needed.',

        link:
            'No login link',

        phish: false,

        why:
            'Informational message without a risky action request.'
    },

    {
        cat: 'Social',

        from:
            'security@instagrarn-alert.example',

        sub:
            'New login detected',

        body:
            'Your profile will be deleted unless you confirm your password.',

        link:
            'http://instagrarn-check.example',

        phish: true,

        why:
            'Lookalike brand spelling plus password request.'
    },

    {
        cat: 'Social',

        from:
            'notifications@social.example',

        sub:
            'Weekly activity summary',

        body:
            'You have 5 new notifications. Open the app to review them.',

        link:
            'No link',

        phish: false,

        why:
            'No credential request and asks user to use the app.'
    },

    {
        cat: 'Lottery',

        from:
            'winner@global-prize.example',

        sub:
            'You won ₹25,00,000!',

        body:
            'Pay the processing charge to release your prize.',

        link:
            'http://claim-prize-fee.example',

        phish: true,

        why:
            'Unexpected prize and advance-fee scam pattern.'
    },

    {
        cat: 'Lottery',

        from:
            'events@college.example',

        sub:
            'Hackathon result',

        body:
            'Results are posted on the college portal. Congratulations to all participants.',

        link:
            'https://portal.college.example',

        phish: false,

        why:
            'Expected context and no sensitive information request.'
    },

    {
        cat: 'Banking',

        from:
            'kyc@secure-bank-update.example',

        sub:
            'KYC verification required',

        body:
            'Upload your PAN, Aadhaar and card details now to avoid blocking.',

        link:
            'http://kyc-secure-bank.example',

        phish: true,

        why:
            'Requests sensitive identity and payment information via suspicious link.'
    },

    {
        cat: 'Technology',

        from:
            'm365-alert@micros0ft-security.example',

        sub:
            'Mailbox full',

        body:
            'Your mailbox will stop receiving messages. Sign in here to increase quota.',

        link:
            'http://m365-quota-login.example',

        phish: true,

        why:
            'Brand lookalike with zero and credential collection.'
    },

    {
        cat: 'Work',

        from:
            'finance@company.example',

        sub:
            'Expense policy update',

        body:
            'The new policy is available in the authenticated internal HR portal.',

        link:
            'No external link',

        phish: false,

        why:
            'Normal internal process and no unusual urgent demand.'
    },

    {
        cat: 'Delivery',

        from:
            'customs@parcel-clearance.example',

        sub:
            'Customs action required',

        body:
            'Your shipment is seized. Send card details to avoid legal action.',

        link:
            'http://customs-release.example',

        phish: true,

        why:
            'Fear language, payment details request, suspicious domain.'
    },

    {
        cat: 'Social',

        from:
            'friend@known.example',

        sub:
            'Photos from yesterday',

        body:
            'I uploaded the photos to our shared drive folder.',

        link:
            'https://drive.known.example',

        phish: false,

        why:
            'Plausible context; still verify if unexpected.'
    },

    {
        cat: 'Lottery',

        from:
            'promo@retailer.example',

        sub:
            'Loyalty points summary',

        body:
            'Your current points balance is 240. Redeem only from the official retailer app.',

        link:
            'No link',

        phish: false,

        why:
            'No payment or credential request.'
    }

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

    const navigation =
        document.getElementById('nav');

    navigation.innerHTML =
        views.map(
            ([id, label]) => `

                <button
                    class="nav-btn ${
                        S.view === id
                        ? 'active'
                        : ''
                    }"
                    data-view="${id}"
                >
                    ${label}
                </button>

            `
        ).join('');


    navigation
        .querySelectorAll('button')
        .forEach(button => {

            button.onclick = () =>
                show(
                    button.dataset.view
                );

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

async function analyzeUrl(event) {

    event.preventDefault();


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

        const response =
            await fetch(
                '/api/analyze',
                {
                    method:
                        'POST',

                    headers: {
                        'Content-Type':
                            'application/json'
                    },

                    body:
                        JSON.stringify({
                            url: url
                        })
                }
            );


        const data =
            await response.json();


        if (!response.ok) {

            throw new Error(
                data.detail
                || 'Analysis failed'
            );
        }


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

function mountLearnLabFlow(roomId) {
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

        mountLearnLabFlow(roomId);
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
const CYBERLAB_V5_META = {"phishing": {"title": "Phishing Triage", "icon": "📧"}, "investigator": {"title": "AI / OSINT Investigation", "icon": "🔎"}, "xss": {"title": "XSS Defense", "icon": "💻"}, "sqli": {"title": "SQL Injection Defense", "icon": "🗄"}, "password": {"title": "Password Security", "icon": "🔑"}, "malware": {"title": "Malware Triage", "icon": "🦠"}, "virus": {"title": "Propagation & Containment", "icon": "🧬"}, "ransomware": {"title": "Ransomware Response", "icon": "🔒"}, "social": {"title": "Social Engineering", "icon": "🧠"}, "weak": {"title": "Weak Credential Defense", "icon": "🔐"}, "leakage": {"title": "Data Exposure Control", "icon": "💧"}};
const CYBERLAB_V5_KEY = "cyberlabArenaV5";

const CYBERLAB_V5 = (() => {
    try {
        return JSON.parse(localStorage.getItem(CYBERLAB_V5_KEY) ||
            '{"xp":0,"completed":{},"sessions":{},"hints":{},"attempts":{}}');
    } catch (_) {
        return {xp:0,completed:{},sessions:{},hints:{},attempts:{}};
    }
})();

function cv5Save() {
    localStorage.setItem(CYBERLAB_V5_KEY, JSON.stringify(CYBERLAB_V5));
}

function cv5Hash(s) {
    let h = 2166136261;
    for (let i=0;i<s.length;i++) {
        h ^= s.charCodeAt(i);
        h = Math.imul(h,16777619);
    }
    return (h>>>0).toString(16).padStart(8,"0");
}

function cv5Token() {
    const b = new Uint8Array(12);
    if (window.crypto?.getRandomValues) {
        window.crypto.getRandomValues(b);
        return [...b].map(x=>x.toString(16).padStart(2,"0")).join("");
    }
    return cv5Hash(Date.now()+"-"+Math.random()) + cv5Hash(Math.random()+"");
}

function cv5Find(id) {
    for (const list of Object.values(CYBERLAB_V5_LABS)) {
        const x = list.find(l=>l.id===id);
        if (x) return x;
    }
    return null;
}

function cv5Unlocked(lab) {
    const list = CYBERLAB_V5_LABS[lab.module] || [];
    const i = list.findIndex(x=>x.id===lab.id);
    return i <= 0 || Boolean(CYBERLAB_V5.completed[list[i-1].id]);
}

function cv5NewSession(lab) {
    const token = cv5Token();
    const artifact = `evidence-${cv5Hash(lab.id+token)}.txt`;
    const session = {
        session_id:`LAB-${token.slice(0,8).toUpperCase()}`,
        target_ip:lab.target,
        artifact,
        flag:`FLAG{${cv5Hash(lab.id+"|"+token+"|v5").toUpperCase()}${cv5Hash(token+"|"+lab.id).toUpperCase()}}`,
        tasks:{briefing:false,target:false,evidence:false,artifact:false},
        history:[],
        started_at:new Date().toISOString()
    };
    CYBERLAB_V5.sessions[lab.id]=session;
    cv5Save();
    return session;
}

function cv5Output(lab,s,command) {
    const raw=String(command||"").trim();
    const [name,...args]=raw.split(/\s+/);
    const cmd=(name||"").toLowerCase();

    if (cmd==="help") return [
        "CyberBox safe commands:",
        "briefing  status  target  inspect  logs",
        "evidence  files  cat <file>  hint",
        "",
        "Commands operate only on this fictional lab session."
    ].join("\n");

    if (cmd==="briefing") {
        s.tasks.briefing=true;
        return `${lab.title}\nDifficulty: ${lab.difficulty}\nMission: investigate the isolated target, correlate evidence, recover the final artifact and capture its flag.`;
    }

    if (cmd==="status") {
        const d=Object.values(s.tasks).filter(Boolean).length;
        return `Session: ${s.session_id}\nTarget: ${s.target_ip}\nObjectives: ${d}/4`;
    }

    if (cmd==="target") {
        s.tasks.target=true;
        return `TARGET ${s.target_ip}\nSTATUS: ONLINE (FICTIONAL ISOLATED LAB)\nSCOPE: local training evidence only\nNext: inspect`;
    }

    if (cmd==="inspect" || cmd==="logs") {
        if (!s.tasks.target) return "Load target context first: target";
        s.tasks.evidence=true;
        const e={
            phishing:"Mail evidence: urgency, sender/domain inconsistency and sensitive-action request require verification.",
            investigator:"OSINT case: correlate URL structure, DNS, RDAP, TLS, IP and reputation evidence.",
            xss:"Web evidence: untrusted input reached an output context; safe encoding/sanitization is required.",
            sqli:"Mock application evidence: unsafe query construction pattern; parameterized queries are the defense.",
            password:"Credential evidence: length, uniqueness and MFA materially improve resistance to guessing.",
            malware:"Static triage evidence: fictional artifact requires hash, metadata, strings and containment review.",
            virus:"Propagation evidence: isolation and segmentation interrupt lateral spread.",
            ransomware:"IR evidence: isolate, preserve evidence, validate backups, then restore safely.",
            social:"Human-layer evidence: urgency/authority must be independently verified.",
            weak:"Credential evidence: reuse and predictable patterns increase compromise risk.",
            leakage:"DLP evidence: sensitive sample data crossed an unauthorized sharing boundary."
        };
        return `EVIDENCE ACQUIRED\n${e[lab.module]||"Training evidence acquired."}\nNext: evidence`;
    }

    if (cmd==="evidence") {
        if (!s.tasks.evidence) return "Collect evidence first: inspect";
        s.tasks.artifact=true;
        return `Correlation complete.\nFinal artifact discovered: ${s.artifact}\nNext: files, then cat ${s.artifact}`;
    }

    if (cmd==="files") {
        return ["briefing.txt","target.txt",s.tasks.artifact?s.artifact:"[final artifact locked]"].join("\n");
    }

    if (cmd==="cat") {
        const f=args.join(" ");
        if (f==="briefing.txt") {s.tasks.briefing=true;return `${lab.title}\n${lab.difficulty}`;}
        if (f==="target.txt") {s.tasks.target=true;return `Target ${s.target_ip}\nIsolated fictional training target`;}
        if (s.tasks.artifact && f===s.artifact) {
            return `FINAL EVIDENCE\nObjectives satisfied.\nFlag: ${s.flag}\nSubmit this flag in the room.`;
        }
        return "File unavailable or locked.";
    }

    if (cmd==="hint") {
        CYBERLAB_V5.hints[lab.id]=Number(CYBERLAB_V5.hints[lab.id]||0)+1;
        cv5Save();
        if (lab.difficulty==="Hard") return "Hint: correlate state changes and inspect the evidence chain; no direct command sequence is revealed.";
        if (lab.difficulty==="Moderate") return "Hint: target context → evidence collection → final artifact.";
        return "Hint: briefing → target → inspect → evidence → files → cat <artifact>";
    }

    return "Unknown training command. Type help.";
}

function cv5Tasks(labId) {
    const lab=cv5Find(labId), s=CYBERLAB_V5.sessions[labId];
    const box=document.getElementById(`cv5-tasks-${labId}`);
    if (!lab || !box) return;
    const t=s?.tasks||{};
    const rows=[
        ["briefing","Read the mission briefing"],
        ["target","Load and inspect the fictional target context"],
        ["evidence","Collect and correlate investigation evidence"],
        ["artifact","Discover the final evidence artifact"]
    ];
    box.innerHTML=rows.map(([k,v],i)=>`<div class="cv5-task ${t[k]?"done":""}"><b>${t[k]?"✓":i+1}</b><span>${esc(v)}</span></div>`).join("");
}

window.cv5Command = labId => {
    const lab=cv5Find(labId), s=CYBERLAB_V5.sessions[labId];
    const input=document.getElementById(`cv5-cmd-${labId}`);
    const term=document.getElementById(`cv5-term-${labId}`);
    if (!lab || !s || !input || !term) return;
    const cmd=input.value.trim(); input.value="";
    const out=cv5Output(lab,s,cmd);
    s.history.push({command:cmd,output:out});
    s.history=s.history.slice(-30);
    cv5Save();
    term.textContent += `\n\ncyberbox$ ${cmd}\n${out}`;
    term.scrollTop=term.scrollHeight;
    cv5Tasks(labId);
};

window.cv5Submit = labId => {
    const lab=cv5Find(labId), s=CYBERLAB_V5.sessions[labId];
    const input=document.getElementById(`cv5-flag-${labId}`);
    if (!lab || !s || !input) return;
    CYBERLAB_V5.attempts[labId]=Number(CYBERLAB_V5.attempts[labId]||0)+1;
    if (!s.tasks.artifact || input.value.trim()!==s.flag) {
        cv5Save(); toast("Incorrect flag or objectives incomplete."); return;
    }
    if (!CYBERLAB_V5.completed[labId]) {
        const hints=Number(CYBERLAB_V5.hints[labId]||0);
        CYBERLAB_V5.xp += Math.max(10,lab.xp-Math.min(Math.floor(lab.xp*.5),hints*10));
    }
    CYBERLAB_V5.completed[labId]=true; cv5Save();
    toast("Flag accepted! XP awarded.");
    cv5RenderModule(lab.module);
};

window.cv5Launch = labId => {
    const lab=cv5Find(labId);
    if (!lab || !cv5Unlocked(lab)) {toast("Complete previous lab first.");return;}
    const s=CYBERLAB_V5.sessions[labId]||cv5NewSession(lab);
    setTitle(`${lab.title}`,`${lab.difficulty} • ${lab.xp} XP • CyberBox practical`);
    document.getElementById("content").innerHTML=`
      <div class="cv5-head">
        <button class="btn secondary" onclick="cv5RenderModule('${lab.module}')">← Back</button>
        <span class="badge cv5-${lab.difficulty.toLowerCase()}">${esc(lab.difficulty)}</span>
        <b>${esc(lab.title)}</b><span>${lab.xp} XP</span>
      </div>
      <div class="two" style="margin-top:16px">
        <div class="card">
          <h3>🎯 Target Machine</h3>
          <div class="cv5-ip">${esc(s.target_ip)}</div>
          <p class="muted">Fictional isolated training target. No traffic is sent to this IP.</p>
          <h3>Objectives</h3><div id="cv5-tasks-${lab.id}"></div>
          <hr><h3>🏁 Capture the Flag</h3>
          <p class="muted">Perform the objectives and recover the flag from the final evidence artifact.</p>
          <div class="row"><input id="cv5-flag-${lab.id}" class="input" placeholder="FLAG{...}" autocomplete="off">
          <button class="btn" onclick="cv5Submit('${lab.id}')">Submit Flag</button></div>
        </div>
        <div class="card">
          <div class="row" style="justify-content:space-between"><h3>⚡ CyberBox</h3><span class="badge">${esc(s.session_id)}</span></div>
          <pre id="cv5-term-${lab.id}" class="terminal cv5-term">CyberBox ready.
Type "help" for safe lab commands.
Target ${esc(s.target_ip)} is a fictional training identifier.</pre>
          <div class="row" style="margin-top:10px"><input id="cv5-cmd-${lab.id}" class="input" placeholder="help" autocomplete="off">
          <button class="btn" onclick="cv5Command('${lab.id}')">Run</button></div>
          <p class="muted">Hints reduce XP. Hard rooms provide only conceptual hints.</p>
        </div>
      </div>`;
    const i=document.getElementById(`cv5-cmd-${lab.id}`);
    if(i)i.addEventListener("keydown",e=>{if(e.key==="Enter")cv5Command(lab.id);});
    cv5Tasks(lab.id);
};

window.cv5RenderModule = moduleId => {
    const list=CYBERLAB_V5_LABS[moduleId]||[];
    const m=CYBERLAB_V5_META[moduleId]||{title:moduleId,icon:"🧪"};
    const done=list.filter(x=>CYBERLAB_V5.completed[x.id]).length;
    setTitle(`${m.icon} ${m.title} Labs`,"10 practical rooms • Easy → Moderate → Hard • CyberBox • CTF");
    document.getElementById("content").innerHTML=`
      <div class="card"><div class="row" style="justify-content:space-between"><div><h2>${m.icon} ${esc(m.title)}</h2>
      <p class="muted">Perform tasks in CyberBox, discover evidence and capture the flag.</p></div>
      <div><div class="metric">${done}/10</div><div class="muted">${CYBERLAB_V5.xp} total XP</div></div></div></div>
      <div class="cv5-grid">${list.map((lab,i)=>{
        const unlocked=cv5Unlocked(lab), done=Boolean(CYBERLAB_V5.completed[lab.id]);
        return `<div class="card cv5-card ${done?"done":""} ${!unlocked?"locked":""}">
          <div class="row" style="justify-content:space-between"><span class="badge cv5-${lab.difficulty.toLowerCase()}">${lab.difficulty}</span><span>LAB ${String(i+1).padStart(2,"0")}</span></div>
          <h3>${esc(lab.title)}</h3><p class="muted">Target: ${unlocked?esc(lab.target):"🔒 Locked"}</p>
          <div class="row" style="justify-content:space-between"><b>${done?"✓ Completed":unlocked?lab.xp+" XP":"Previous lab required"}</b>
          <button class="btn ${done?"secondary":""}" ${unlocked?"":"disabled"} onclick="cv5Launch('${lab.id}')">${done?"Review":unlocked?"Start Lab":"Locked"}</button></div>
        </div>`;}).join("")}</div>`;
};

// Append v5 entry cards after original renderers, preserving all existing modules.
if (typeof renderers !== "undefined") {
    Object.keys(CYBERLAB_V5_LABS).forEach(moduleId=>{
        const original=renderers[moduleId];
        if(typeof original!=="function")return;
        renderers[moduleId]=()=>{
            original();
            const c=document.getElementById("content");
            if(!c)return;
            const done=CYBERLAB_V5_LABS[moduleId].filter(x=>CYBERLAB_V5.completed[x.id]).length;
            c.insertAdjacentHTML("beforeend",`<div class="card cv5-entry"><div class="row" style="justify-content:space-between"><div>
            <h2>⚡ Advanced Cyber Training Arena</h2><p class="muted">10 hands-on labs: 3 Easy • 4 Moderate • 3 Hard • CyberBox • CTF</p></div>
            <b>${done}/10 complete</b></div><button class="btn" onclick="cv5RenderModule('${moduleId}')">Open 10 Labs →</button></div>`);
        };
    });
}

(function(){
    if(document.getElementById("cv5-style"))return;
    const s=document.createElement("style");s.id="cv5-style";
    s.textContent=`
    .cv5-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;margin-top:16px}
    .cv5-card{min-height:175px}.cv5-card.locked{opacity:.55}.cv5-card.done{outline:1px solid rgba(70,200,120,.5)}
    .cv5-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
    .cv5-ip{font:800 28px monospace;letter-spacing:1px;margin:12px 0}
    .cv5-task{display:flex;gap:10px;padding:10px;margin:8px 0;border:1px solid rgba(128,128,128,.25);border-radius:10px}
    .cv5-task.done{border-color:rgba(70,200,120,.55)}
    .cv5-term{min-height:360px;max-height:520px;overflow:auto;white-space:pre-wrap}
    .cv5-easy{border-color:rgba(70,200,120,.45)!important}.cv5-moderate{border-color:rgba(230,170,60,.55)!important}
    .cv5-hard{border-color:rgba(230,80,80,.55)!important}.cv5-entry{margin-top:18px}`;
    document.head.appendChild(s);
})();

// FRONTEND BUILD: 5.0.0


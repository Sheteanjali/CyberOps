"use strict";

(() => {
  const lesson = (id, title, explanation, terms, example, flow, walkthrough, compare, takeaways, matches, questions) => ({
    id, title, explanation, terms, example, flow, walkthrough, compare, takeaways, matches, questions
  });
  const modules = [
    {
      id: "fundamentals", title: "Cybersecurity Fundamentals",
      summary: "Start with what security protects, why it matters, and how people make safer decisions.",
      lessons: [
        lesson("security-goals", "What cybersecurity protects",
          "Cybersecurity is the practice of protecting devices, information, and services from misuse or disruption. Start with the everyday goal: the right people can use trustworthy information when they need it.",
          [["Confidentiality", "Information is seen only by people and systems that should see it."], ["Integrity", "Information stays correct and changes are authorized."], ["Availability", "Systems and information are usable when needed."]],
          "A clinic protects patient records from casual viewing (confidentiality), prevents an incorrect medicine dose from being saved (integrity), and keeps appointment systems available (availability). These goals can sometimes compete, so context matters.",
          [["Information", "What needs protection?"], ["Threat", "What could cause harm?"], ["Safeguard", "What reduces likelihood or impact?"], ["Review", "Did the safeguard work?"]],
          ["Name the information or service that matters.", "Describe a plausible way it could be exposed, changed, or interrupted.", "Choose a safeguard that addresses that risk.", "Check whether the safeguard works without blocking legitimate use."],
          [["Confidentiality", "Limit access to approved people and services."], ["Integrity", "Keep information accurate and detect unauthorized changes."]],
          ["Security is about protecting people, information, and services.", "Confidentiality, integrity, and availability are useful goals, not a complete security plan.", "Safeguards should fit the risk and the people using the system."],
          [["Confidentiality", "Only approved readers can view the data."], ["Integrity", "Changes are correct and authorized."], ["Availability", "A service can be used when required."]],
          [
            {prompt:"A shared schedule is changed accidentally and nobody notices. Which goal was most directly harmed?", scenario:true, choices:["Integrity","Confidentiality","Availability"], answer:0, explanation:"The schedule's correctness was harmed, so integrity is the closest goal."},
            {prompt:"True or false: a control can reduce risk without eliminating it.", choices:["True","False"], answer:0, explanation:"Controls can reduce likelihood or impact, but remaining risk still needs to be understood."}
          ]),
        lesson("risk-and-safeguards", "Risk, threats, and safeguards",
          "Security decisions are easier when we separate a possible cause of harm from the weakness it could use and the result that could follow. A risk is a reasoned view of likelihood and impact, not a guarantee that an incident will happen.",
          [["Threat", "A possible cause of an unwanted event, such as a mistake, outage, or malicious act."], ["Vulnerability", "A weakness that could make harm easier."], ["Control", "A safeguard intended to reduce likelihood, impact, or both."], ["Risk", "A considered combination of how plausible an event is and how harmful it could be."]],
          "A laptop without disk encryption could expose saved files if it is lost. Encryption is a control; it reduces the likely impact, but does not stop the laptop from being lost.",
          [["Asset", "Identify what matters."], ["Weakness", "Find what could make it vulnerable."], ["Impact", "Describe the possible consequence."], ["Control", "Reduce likelihood or impact."], ["Review", "Check remaining risk."]],
          ["Describe a specific asset and the value it provides.", "State a plausible unwanted event.", "Identify a weakness only when there is evidence for it.", "Select a proportionate safeguard and note what it cannot prevent."],
          [["Prevention", "Try to stop an event from occurring."], ["Detection", "Help notice an event or change."], ["Recovery", "Help restore an acceptable service after disruption."]],
          ["A threat is not the same thing as a vulnerability.", "No single control removes every risk.", "Residual risk should be understood and reviewed."],
          [["Threat", "A possible cause of harm."], ["Vulnerability", "A weakness that could be used or triggered."], ["Control", "A safeguard that changes likelihood or impact."]],
          [
            {prompt:"A staff member clicks an unexpected link. Which item is the safeguard in this example?", choices:["A phishing-resistant sign-in control","The unexpected message","The account that received it"], answer:0, explanation:"The sign-in control is a safeguard; the message is part of the threat scenario."},
            {prompt:"A backup exists but has never been restored in a test. What is the careful conclusion?", choices:["Recovery capability is not yet verified","All data is certainly safe","The backup prevents every outage"], answer:0, explanation:"A backup may help recovery, but a restore test is needed to verify it can be used."}
          ])
      ]
    },
    {
      id: "computer-internet", title: "Computer and Internet Fundamentals",
      summary: "Understand devices, software, accounts, browsers, and how information moves across the internet.",
      lessons: [
        lesson("devices-software", "Devices, software, and accounts",
          "A computer uses physical parts to run software. An operating system coordinates those parts, applications perform tasks, and accounts represent identities that receive permissions.",
          [["Hardware", "Physical components such as a processor, memory, or storage."], ["Operating system", "Core software that manages a device and provides common services."], ["Application", "Software used for a particular task."], ["Account", "A named identity used to authenticate and receive permissions."]],
          "A photo app asks the operating system to read a selected file. The operating system checks the app's access and asks storage to provide the file.",
          [["Person", "Chooses an action."], ["Application", "Requests a task."], ["Operating system", "Applies device rules."], ["Hardware", "Performs the work."]],
          ["Separate the physical device from the programs running on it.", "Identify which account is active.", "Notice which permissions an application requests.", "Give only the access needed for the task."],
          [["Authentication", "Prove which account is being used."], ["Authorization", "Decide what that account may do."]],
          ["Devices, operating systems, applications, and accounts are different parts of a system.", "Signing in establishes an identity; permissions determine allowed actions.", "Reviewing requested access helps reduce unnecessary exposure."],
          [["Hardware", "Physical parts of a device."], ["Application", "A program that performs a user task."], ["Authorization", "The decision about permitted actions."]],
          [
            {prompt:"A person signs in successfully but cannot view a restricted file. Which concept most directly explains the restriction?", choices:["Authorization","Authentication","Availability"], answer:0, explanation:"Authentication can succeed while authorization still denies a particular action."},
            {prompt:"An app asks for access to a contact list it does not need for its stated task. What is a prudent response?", choices:["Review and deny unnecessary permission","Grant every permission by default","Disable all device updates"], answer:0, explanation:"Grant only permissions needed for the app's purpose and follow your organization's policy."}
          ]),
        lesson("internet-basics", "How the internet finds services",
          "The internet is a network of connected networks. Devices use addresses to communicate, names help people find services, and protocols describe how messages are exchanged.",
          [["IP address", "A network-layer address used to route packets to a destination."], ["Domain name", "A human-readable name that can be resolved to network information."], ["DNS", "A distributed naming system that helps find records for domain names."], ["Protocol", "A shared set of rules for communication."]],
          "When you enter a site name, a browser may use DNS to find address information, connect to a server, and request a page using a web protocol.",
          [["Name", "A person enters a domain."], ["DNS lookup", "The device asks for relevant name records."], ["Connection", "The client contacts a service address."], ["Request", "The client asks for a resource."]],
          ["A name is convenient for people; it is not itself the destination's complete identity.", "DNS provides records, not a guarantee that a site is trustworthy.", "The browser and service still need to communicate using suitable protocols.", "Check the full domain and context before trusting a page."],
          [["Domain name", "Readable label used to locate a service."], ["IP address", "Address used for network delivery."]],
          ["Names and addresses serve different purposes.", "DNS answers can change and may include several kinds of record.", "A working connection is not proof that a service is safe."],
          [["DNS", "Looks up records associated with names."], ["Protocol", "Rules shared by communicating systems."], ["IP address", "Network address used in packet delivery."]],
          [
            {prompt:"A browser successfully resolves a domain. What does that prove?", choices:["It received usable name information, not that the site is trustworthy","The site is free of malware","The domain owner is verified"], answer:0, explanation:"DNS resolution helps locate services. It does not certify their safety or ownership."},
            {prompt:"Why can a domain name and an IP address not be treated as identical?", choices:["One is a readable name and the other is a network address","Both are passwords","An IP address is always permanent"], answer:0, explanation:"Names are mapped to records; addresses are used for network delivery and can change."}
          ])
      ]
    },
    {
      id: "networking", title: "Networking Fundamentals and Security",
      summary: "Learn network building blocks, traffic flow, common defensive boundaries, and secure communication.",
      lessons: [
        lesson("network-building-blocks", "Networks, routers, and boundaries",
          "A network lets devices exchange information. Switches connect devices within a local network, routers move traffic between networks, and carefully designed boundaries limit unnecessary communication.",
          [["Packet", "A unit of data carried across a network."], ["Router", "A device that forwards traffic between networks."], ["Firewall", "A control that permits or blocks traffic according to defined rules."], ["Segmentation", "Dividing a network into areas with limited paths between them."]],
          "A visitor Wi-Fi network can be separated from internal business devices. The separation is useful only when the rules between the two areas are configured and maintained.",
          [["Device", "Creates or receives traffic."], ["Local network", "Carries traffic within an area."], ["Boundary rule", "Allows only required communication."], ["Destination service", "Receives permitted traffic."]],
          ["Identify the source device and destination service.", "Describe why communication is needed.", "Allow only the required path and service.", "Review rules and observe whether legitimate work still functions."],
          [["Flat network", "Many devices can reach one another."], ["Segmented network", "Paths are limited to defined needs."]],
          ["A network boundary is a policy point, not magic protection.", "Segmentation can reduce how far an incident spreads.", "Rules should be specific, reviewed, and tested safely."],
          [["Router", "Forwards packets between networks."], ["Firewall", "Applies traffic rules."], ["Segmentation", "Limits paths between network areas."]],
          [
            {prompt:"A printer does not need to communicate with payroll servers. Which design idea can reduce that unnecessary path?", choices:["Network segmentation with appropriate rules","A longer domain name","Disabling all backups"], answer:0, explanation:"Segmentation and least-necessary communication can reduce exposure between areas."},
            {prompt:"A firewall rule is broad and has no documented owner. What is a sensible next step?", choices:["Review purpose, scope, and owner before changing it","Assume the rule is safe forever","Open every port to avoid disruption"], answer:0, explanation:"Rules need a clear purpose and owner; review through the approved change process."}
          ]),
        lesson("secure-networking", "Secure communication and Wi-Fi",
          "Network security combines trustworthy configuration, protected communication, and careful use of access points. Encryption can protect information in transit, but it does not make every endpoint or service trustworthy.",
          [["TLS", "A protocol family used to protect communication, including confidentiality and integrity when correctly configured."], ["VPN", "An encrypted tunnel between endpoints or networks; it does not make all traffic harmless."], ["SSID", "The name advertised for a Wi-Fi network."], ["Certificate", "A signed digital object used to associate a public key with an identity under a trust system."]],
          "On public Wi-Fi, HTTPS can protect a connection between a browser and a website. A fake lookalike site can still mislead a person, so checking the site identity remains important.",
          [["Choose a known network", "Avoid lookalike access points."], ["Connect securely", "Use protected protocols."], ["Verify identity", "Check the service name and certificate context."], ["Limit exposure", "Avoid sensitive work on untrusted devices or networks."]],
          ["Use trusted networks where possible and follow organizational policy.", "Prefer encrypted protocols for sensitive communication.", "Check the destination, not just the lock icon.", "Report unexpected certificate or sign-in warnings instead of bypassing them."],
          [["Encryption", "Makes content unreadable without the needed key."], ["Authentication", "Checks a claimed identity."], ["VPN", "Creates a protected tunnel, not a universal trust guarantee."]],
          ["Encryption protects communication under particular assumptions.", "A VPN does not remove phishing, malware, or endpoint risks.", "Do not train yourself to click through security warnings."],
          [["TLS", "Protects communication when properly configured."], ["SSID", "Displayed Wi-Fi network name."], ["VPN", "Encrypted tunnel for network traffic."]],
          [
            {prompt:"A browser shows a secure connection indicator. What should you still check?", choices:["The domain and whether it is the intended service","Whether the page has a padlock icon only","Whether the Wi-Fi name sounds familiar"], answer:0, explanation:"Encrypted transport does not prove that the destination is the service you intended."},
            {prompt:"What does a VPN primarily provide?", choices:["A protected network tunnel, not a guarantee that all destinations are safe","Automatic removal of malicious files","Proof that every website is legitimate"], answer:0, explanation:"A VPN protects a path under its configuration; endpoint and destination risks remain."}
          ])
      ]
    },
    {
      id: "web-security", title: "Web-Based Security",
      summary: "Understand browsers, websites, sessions, common web risks, and the protections users and developers rely on.",
      lessons: [
        lesson("web-requests", "How web pages and sessions work",
          "A browser requests resources from a web service. Some information is public; other actions rely on a signed-in session. A session helps a service remember an authenticated state, so it must be protected.",
          [["HTTP", "A request-and-response protocol used by web clients and servers."], ["Cookie", "A small value a browser may store and send to a site, often for session state."], ["Session", "Server-side or client-assisted context that links related requests to a user or activity."], ["HTTPS", "HTTP carried over a protected TLS connection."]],
          "After signing in, a browser may send a session cookie with later requests. If an attacker obtains a valid session token, they may be able to act as that session until it expires or is revoked.",
          [["Browser request", "Asks for a page or action."], ["Service check", "Validates the request and its session."], ["Response", "Returns data or a result."], ["Session update", "Maintains or ends the sign-in context."]],
          ["Use a trusted sign-in page and verify its domain.", "Keep browsers and devices updated.", "Sign out on shared devices and report unexpected sign-in notices.", "Developers should protect session tokens and expire or revoke them appropriately."],
          [["Authentication", "Establishes an account identity."], ["Session management", "Maintains a signed-in context across requests."]],
          ["A session token should be treated like a temporary credential.", "HTTPS protects data in transit but does not validate every user decision.", "Session handling should include secure storage, expiration, and revocation."],
          [["Cookie", "Browser-held data sent under site rules."], ["Session", "Context for related requests."], ["HTTPS", "HTTP protected by TLS."]],
          [
            {prompt:"A user signs out on a shared computer. Why is that useful?", choices:["It helps end the active session on that device","It deletes the user's account","It changes the site's domain"], answer:0, explanation:"Ending the session reduces the chance another person can reuse that signed-in context."},
            {prompt:"What does HTTPS alone not prove?", choices:["That a page is the legitimate service the user intended","That data is protected in transit when correctly configured","That the browser reached a server"], answer:0, explanation:"A secure connection can still be established to an impersonating or unwanted site."}
          ]),
        lesson("web-threats", "Phishing, privacy, and safe web choices",
          "Phishing tries to influence a person into revealing information or taking an unsafe action. A convincing message can use real branding; the safer response is to verify the request through a separate trusted route.",
          [["Phishing", "Deceptive communication designed to influence a person into disclosing information or taking an unsafe action."], ["Origin", "The combination of scheme, host, and port that identifies a web origin."], ["MFA", "Multi-factor authentication, which uses more than one type of proof."], ["Privacy", "Appropriate control over personal information and its use."]],
          "A message says a payment is overdue and supplies a new bank account. Rather than replying to the message, verify the change through a known vendor contact or approved process.",
          [["Pause", "Notice urgency or unusual requests."], ["Inspect", "Check sender and destination carefully."], ["Verify separately", "Use a trusted contact route."], ["Report", "Share suspicious messages with the right team."]],
          ["Treat unexpected urgency, secrecy, or credential requests as reasons to pause.", "Do not open an unexpected attachment just to see what it contains.", "Navigate using a known bookmark or official app rather than a message link.", "If information was shared, report it promptly and follow support instructions."],
          [["Password", "A knowledge factor that should remain private."], ["MFA", "Adds another factor; it does not make phishing impossible."]],
          ["A displayed sender name can be misleading.", "MFA reduces some account risks but is not a reason to ignore unusual prompts.", "Verify sensitive changes independently."],
          [["Phishing", "Deception intended to influence action or disclosure."], ["MFA", "Authentication using multiple factor types."], ["Privacy", "Appropriate handling of personal information."]],
          [
            {prompt:"A supplier emails new payment details and asks for same-day action. What is the safest next step?", scenario:true, choices:["Verify through a previously known trusted channel","Reply to the email to confirm","Use the new account details because the logo matches"], answer:0, explanation:"Payment changes should be independently verified through an established contact route."},
            {prompt:"An unexpected MFA prompt appears when you are not signing in. What should you do?", scenario:true, choices:["Deny it and report or investigate through approved support","Approve it to make the notification stop","Send the code to the person who called"], answer:0, explanation:"Unsolicited prompts may indicate an attempted sign-in; do not approve or share codes."}
          ])
      ]
    },
    {
      id: "application-security", title: "Application Security",
      summary: "Learn how secure design, careful input handling, testing, and maintenance protect software.",
      lessons: [
        lesson("secure-design", "Secure design and the software lifecycle",
          "Application security starts before code is written. Teams identify important data and trust boundaries, design protections, test changes, and maintain software after release.",
          [["Threat modeling", "A structured way to reason about assets, trust boundaries, possible misuse, and mitigations."], ["Attack surface", "The places where a system can receive input or expose functionality."], ["Secure default", "A starting configuration that avoids unnecessary access or exposure."], ["Dependency", "An external component a program relies on."]],
          "A file-upload feature should decide allowed file types, size limits, storage location, access rules, and failure handling before implementation.",
          [["Plan", "Identify assets and boundaries."], ["Build", "Use safe defaults and reviewed components."], ["Test", "Check expected and unexpected behavior."], ["Release", "Deploy through an approved process."], ["Maintain", "Patch, monitor, and retire responsibly."]],
          ["List what the application must protect.", "Map where data crosses from one trust area to another.", "Consider misuse and failure cases.", "Assign mitigations and verify them in review and testing."],
          [["Authentication", "Who is making the request?"], ["Authorization", "Is that identity allowed to perform this action?"]],
          ["Security is a lifecycle activity, not a final scan.", "A secure design assumes components can fail.", "Dependencies need inventory and timely maintenance."],
          [["Threat modeling", "Structured reasoning about design risks."], ["Attack surface", "Inputs and features reachable by users or systems."], ["Secure default", "A safer initial configuration."]],
          [
            {prompt:"A new export feature handles sensitive records. What should the team decide early?", choices:["Who can export, what is logged, and how exported data is protected","Only the button color","How to remove all testing"], answer:0, explanation:"Access, auditability, data handling, and safe failure should be designed with the feature."},
            {prompt:"A dependency receives an important security update. What is a responsible response?", choices:["Assess and apply it through the tested release process","Ignore it because the application code is unchanged","Download an unknown replacement from a forum"], answer:0, explanation:"Dependencies are part of the software supply chain and should be assessed and maintained."}
          ]),
        lesson("input-and-access", "Input handling and access control",
          "Applications receive data from users and other systems. Treat input according to its context, keep code separate from data, and check authorization for each protected action.",
          [["Validation", "Checking whether input meets expected rules."], ["Output encoding", "Representing data safely for the context where it is displayed."], ["Parameterized query", "A database query that keeps values separate from query syntax."], ["Least privilege", "Giving an identity only the access needed for its work."]],
          "A search page should pass the search term as a parameter rather than building database instructions by joining raw text into a query.",
          [["Receive", "Treat external input as untrusted."], ["Validate", "Check type, size, and allowed meaning."], ["Use safely", "Keep data separate from executable instructions."], ["Authorize", "Check permission for the specific resource and action."]],
          ["Validate at the application boundary.", "Use context-appropriate output handling.", "Use bound parameters for database values.", "Check authorization server-side for every protected operation."],
          [["Validation", "Does this value meet expected rules?"], ["Authorization", "May this identity perform this operation?"]],
          ["Validation does not replace safe use of input.", "Client-side checks improve usability but server-side checks enforce rules.", "Least privilege limits the damage of mistakes and compromised accounts."],
          [["Parameterized query", "Separates data values from query structure."], ["Output encoding", "Makes data safe for a display context."], ["Least privilege", "Limits permissions to a genuine need."]],
          [
            {prompt:"A database search builds SQL by concatenating a user's search text. Which safer design should be preferred?", choices:["A parameterized query","A longer warning message","Disabling database backups"], answer:0, explanation:"Parameterized queries keep the supplied value separate from SQL syntax."},
            {prompt:"A user can view a record by changing an identifier in a URL. What must the service check?", choices:["Authorization for that record and action","Only whether the identifier is numeric","Whether the browser is in dark mode"], answer:0, explanation:"The server must authorize access to the specific resource, not trust a client-supplied identifier."}
          ])
      ]
    },
    {
      id: "endpoint-security", title: "Operating System and Endpoint Security",
      summary: "Understand endpoint hardening, identity, updates, malware concepts, and safe evidence-aware response.",
      lessons: [
        lesson("endpoint-basics", "Operating systems and endpoint hygiene",
          "An endpoint is a device such as a laptop, server, or phone. It relies on an operating system, applications, accounts, and settings. Keeping these pieces maintained reduces avoidable exposure.",
          [["Endpoint", "A device that connects to or uses a network or service."], ["Patch", "A software update that may fix defects, including security weaknesses."], ["Hardening", "Reducing unnecessary features, permissions, and exposure."], ["Endpoint protection", "Controls that help prevent, detect, or respond to device risks."]],
          "A managed laptop receives operating-system updates, uses a standard user account for everyday work, and encrypts its storage according to organizational policy.",
          [["Inventory", "Know which devices and software exist."], ["Update", "Apply supported fixes safely."], ["Limit", "Reduce unnecessary access and services."], ["Monitor", "Review relevant device health signals."]],
          ["Use supported software and update through trusted channels.", "Use a standard account for routine work when possible.", "Enable approved device protections and encryption.", "Report unusual device behavior to the support team."],
          [["Standard user", "A normal account with limited system-changing permission."], ["Administrator", "An account with elevated ability to change system settings."]],
          ["Updates need a trusted source and managed rollout.", "A single protection tool cannot prevent every incident.", "Device inventory helps teams find unsupported software."],
          [["Patch", "Update that fixes or improves software."], ["Hardening", "Reducing unnecessary exposure."], ["Endpoint", "A connected computing device."]],
          [
            {prompt:"Why use a standard account for everyday tasks?", choices:["It limits unintended system-wide changes","It guarantees the device cannot be infected","It replaces the need for updates"], answer:0, explanation:"Least privilege reduces the scope of mistakes; it does not eliminate all threats."},
            {prompt:"A device runs unsupported software. What is the best long-term action?", choices:["Plan a supported upgrade or retirement with the responsible team","Hide the device from inventory","Assume antivirus makes it safe"], answer:0, explanation:"Unsupported software may no longer receive fixes and should be addressed through a managed plan."}
          ]),
        lesson("malware-and-response", "Malware concepts and cautious response",
          "Malware is software used to perform unwanted actions. An alert is a signal to investigate, not proof by itself. A careful response preserves context, limits harm, and follows approved procedures.",
          [["Malware", "Software intended to perform unwanted or harmful actions."], ["Indicator", "An observable clue that may help identify activity."], ["False positive", "A detection that flags activity that is not actually malicious."], ["Containment", "A controlled step to limit spread or impact while investigation continues."]],
          "An endpoint alert reports an unfamiliar process. Analysts compare the process details, parent process, timing, user context, and related signals before deciding whether containment is justified.",
          [["Alert", "A system raises a signal."], ["Validate", "Review context and corroborating evidence."], ["Decide", "Follow policy and consider impact."], ["Respond", "Use an approved, recorded action."], ["Review", "Confirm outcome and lessons."]],
          ["Do not open or run a suspicious file to investigate it.", "Record where the alert came from and what is known.", "Use approved support or incident channels for containment.", "Preserve relevant context and verify the outcome."],
          [["Detection", "A signal that something may need attention."], ["Incident", "A confirmed or managed security event under organizational criteria."]],
          ["An alert is not automatically an incident.", "Evidence should be interpreted with source and context.", "Containment can affect business operations and must follow authority and policy."],
          [["Indicator", "Observable clue used during review."], ["False positive", "Benign activity incorrectly flagged."], ["Containment", "A step to limit potential impact."]],
          [
            {prompt:"One alert appears with no corroborating evidence. What is the careful response?", choices:["Validate context before making a high-impact decision","Declare a breach as certain","Delete the alert record"], answer:0, explanation:"An alert is a signal; gather reliable context and follow the investigation process."},
            {prompt:"A colleague finds a suspicious attachment. What should they do?", choices:["Avoid opening it and report it through approved channels","Forward it to personal email for testing","Rename it and run it"], answer:0, explanation:"Do not execute suspicious files; report and preserve context according to policy."}
          ])
      ]
    },
    {
      id: "cryptography", title: "Cryptography and Data Security",
      summary: "Build intuition for encryption, hashing, digital signatures, keys, privacy, and safe data handling.",
      lessons: [
        lesson("crypto-basics", "Encryption, hashing, and signatures",
          "Cryptography uses mathematical methods and keys to protect information. Encryption is reversible for someone with the right key; hashing creates a fixed-size digest; signatures help verify who signed data and whether it changed.",
          [["Encryption", "Transforms data so it can be read only with the required key."], ["Hash", "A fixed-size digest calculated from data; secure hashes are designed to make certain attacks impractical."], ["Digital signature", "A cryptographic proof created with a private key and checked with a corresponding public key."], ["Key", "Secret or public cryptographic material used by an algorithm."]],
          "A downloaded file's hash can be compared with a trusted published digest to check whether the bytes match. A match does not prove the file is safe; it only supports that comparison.",
          [["Plaintext", "Readable original information."], ["Algorithm and key", "Apply a cryptographic operation."], ["Ciphertext or digest", "Protected output or fixed-size fingerprint."], ["Verification", "Check using the correct key or trusted reference."]],
          ["Choose the goal: confidentiality, integrity check, or authenticity.", "Use a well-reviewed standard rather than inventing a cipher.", "Protect secret keys and define how they are rotated or revoked.", "Interpret a successful hash or signature check only for what it proves."],
          [["Symmetric encryption", "Uses the same secret key to encrypt and decrypt."], ["Public-key cryptography", "Uses related public and private keys for particular operations."]],
          ["Encryption, hashing, and signing are different operations.", "Key management is as important as algorithm choice.", "A cryptographic check proves only the relationship it actually verifies."],
          [["Hash", "Fixed-size digest of input data."], ["Encryption", "Reversible transformation with an appropriate key."], ["Digital signature", "Helps verify data origin and integrity."]],
          [
            {prompt:"A file's hash matches a trusted reference. What can you conclude?", scenario:true, choices:["The compared bytes match that reference, not that the file is harmless","The file is definitely safe to run","The author is automatically identified"], answer:0, explanation:"A hash comparison supports integrity relative to a trusted digest; it does not determine intent or safety."},
            {prompt:"True or false: a cryptographic hash is normally designed to be decrypted back into the original message.", choices:["True","False"], answer:1, explanation:"A hash is a one-way digest; it is not encryption and has no decryption key."}
          ]),
        lesson("data-protection", "Protecting data through its lifecycle",
          "Data protection includes deciding what information is necessary, where it is stored, who can access it, how it is shared, and when it should be deleted. Collecting less can reduce the consequences of exposure.",
          [["Data classification", "Grouping information by sensitivity and handling needs."], ["Data minimization", "Collecting and retaining only information needed for a clear purpose."], ["Retention", "How long information is kept."], ["Pseudonymization", "Replacing direct identifiers with other values while retaining a way to reconnect them under controls."]],
          "A training service can use fictional accounts instead of collecting real student identity details. This reduces the amount of sensitive data the service must protect.",
          [["Collect", "Have a clear purpose."], ["Store", "Use approved locations and access."], ["Use and share", "Respect purpose and permissions."], ["Retain", "Keep only as long as needed."], ["Dispose", "Remove securely under policy."]],
          ["Classify information using approved categories.", "Limit collection and access to a genuine need.", "Protect data in storage and when shared.", "Follow retention and secure disposal requirements."],
          [["Anonymization", "Designed so identity cannot reasonably be recovered."], ["Pseudonymization", "Uses substitute identifiers but may be reversible with additional information."]],
          ["Data needs protection throughout its lifecycle.", "Pseudonymized information may still be personal or sensitive.", "Privacy requirements depend on context and applicable rules."],
          [["Data minimization", "Collect only what is needed."], ["Retention", "The period data is kept."], ["Pseudonymization", "Replacing identifiers while preserving controlled linkage."]],
          [
            {prompt:"Why use fictional data in a beginner training activity?", choices:["It teaches the concept without exposing real people's information","It guarantees every system is secure","It removes the need to explain privacy"], answer:0, explanation:"Synthetic examples reduce exposure of real personal information while supporting learning."},
            {prompt:"A pseudonymized dataset is shared. What assumption is safest?", choices:["It may still be sensitive if re-identification is possible","It is always anonymous","It no longer needs access controls"], answer:0, explanation:"Pseudonymization does not necessarily prevent re-identification or remove privacy obligations."}
          ])
      ]
    },
    {
      id: "cloud-modern", title: "Cloud and Modern Security",
      summary: "Explore cloud responsibility, identity-first controls, containers, APIs, and modern service dependencies.",
      lessons: [
        lesson("cloud-responsibility", "Cloud services and shared responsibility",
          "Cloud services rent computing capabilities through a provider. The provider and customer each have duties; the exact split depends on the service type and contract.",
          [["Shared responsibility", "A division of security duties between a cloud provider and its customer."], ["IaaS", "Infrastructure as a service; the customer generally manages more of the operating environment."], ["SaaS", "Software as a service; the provider operates the application, while customers still manage identities, data, and settings."], ["Misconfiguration", "A setting that does not match intended security needs."]],
          "A provider may secure the physical data center, while a customer still chooses who can access a cloud folder and whether a link is public.",
          [["Provider", "Protects parts of the underlying service."], ["Customer", "Manages identities, data, and assigned settings."], ["Configuration", "Applies the service's available controls."], ["Review", "Checks access and exposure over time."]],
          ["Identify the service model and documented responsibility split.", "Protect administrator identities and recovery methods.", "Review sharing, access, logging, and backups.", "Revisit configuration after service or business changes."],
          [["Cloud control", "A setting or process available in a service."], ["Identity", "A user, service, or workload represented in the system."]],
          ["Moving to cloud does not transfer every security duty.", "A provider feature must still be configured and monitored.", "Access settings can change as teams and services evolve."],
          [["IaaS", "Cloud infrastructure where the customer manages more layers."], ["SaaS", "Provider-operated application with customer identity and data duties."], ["Misconfiguration", "A setting that creates unintended exposure or weakness."]],
          [
            {prompt:"A cloud storage link is set to 'anyone with the link'. Who should review this exposure?", choices:["The customer responsible for data sharing and access settings","Only the data center electrician","Nobody, because the service is cloud-hosted"], answer:0, explanation:"Cloud customers usually remain responsible for identity, data access, and sharing configuration."},
            {prompt:"What is a good starting point when adopting a cloud service?", choices:["Understand the provider/customer responsibility split","Assume the provider handles every setting","Disable logging to simplify setup"], answer:0, explanation:"The specific division depends on the service and should be understood before use."}
          ]),
        lesson("modern-services", "APIs, containers, and supply chains",
          "Modern systems are assembled from services that communicate through APIs and software components. Security depends on identity, authorization, careful configuration, and knowing which components are in use.",
          [["API", "A defined interface through which software requests data or actions."], ["Container", "A packaged application environment that shares the host operating-system kernel."], ["Software supply chain", "The people, processes, and components involved in producing and delivering software."], ["Secret", "Sensitive authentication material such as an API token or private key."]],
          "An application calls an API using a service identity. That identity should receive only the permissions it needs, and its secret should not be placed in public source code.",
          [["Build", "Select and inventory components."], ["Identify", "Give services explicit identities."], ["Authorize", "Grant narrow permissions."], ["Deploy", "Use reviewed configuration."], ["Monitor", "Track changes and service behavior."]],
          ["Keep an inventory of components and their supported versions.", "Protect credentials using approved secret storage.", "Authenticate and authorize every sensitive API action.", "Review container images and deployment configuration through trusted processes."],
          [["Authentication", "Establish which service or user is calling."], ["Authorization", "Limit what the caller may do."]],
          ["An API is a boundary that needs access control.", "Containers do not create a complete security boundary by themselves.", "Third-party components need maintenance and provenance review."],
          [["API", "Interface used for software-to-software requests."], ["Secret", "Sensitive credential that must be protected."], ["Supply chain", "Components and processes that deliver software."]],
          [
            {prompt:"Where should an application API token generally be stored?", choices:["In an approved secret-management system","In a public code repository","Inside a screenshot shared broadly"], answer:0, explanation:"Secrets should be managed through approved protected storage and access controls."},
            {prompt:"A container is running. What is the accurate security statement?", choices:["It packages an environment but still needs host and configuration security","It makes the host immune to compromise","It automatically prevents excessive API access"], answer:0, explanation:"Containers help package software but do not replace host hardening, access control, and maintenance."}
          ])
      ]
    },
    {
      id: "cyber-domains", title: "Cybersecurity Domains",
      summary: "Survey SOC, defensive and offensive security roles, forensics, incident response, OSINT, and governance.",
      lessons: [
        lesson("security-careers", "Security teams and professional roles",
          "Cybersecurity includes many kinds of work. Teams monitor, assess, investigate, advise, and improve systems. Ethical boundaries, permission, and clear scope apply to every role.",
          [["SOC", "A security operations center that monitors and coordinates analysis of security signals."], ["Blue team", "Defensive roles focused on protecting and improving systems."], ["Red team", "Authorized assessment roles that test defenses within an agreed scope."], ["Ethical hacking", "Authorized security testing within a written, limited scope that respects law, safety, and agreed rules."], ["GRC", "Governance, risk, and compliance activities that connect security to policy and obligations."]],
          "A red-team exercise is not permission to test any system. The written scope defines the approved targets, time, methods, contacts, and stop conditions.",
          [["Prevent", "Design and operate safeguards."], ["Observe", "Monitor signals and system health."], ["Assess", "Test agreed controls within scope."], ["Improve", "Use findings to make measured changes."]],
          ["Identify the purpose and boundaries of a security task.", "Confirm written authorization and a named owner.", "Use the approved tools and procedures only.", "Report findings with evidence, impact, and remediation context."],
          [["Red team", "Authorized testing from an assessor's perspective."], ["Blue team", "Protection, monitoring, and response."], ["Purple collaboration", "Coordination that helps testing improve defense."]],
          ["Role names vary between organizations.", "Authorization and scope are prerequisites for testing.", "Security work should communicate uncertainty and evidence clearly."],
          [["SOC", "Monitoring and coordination function."], ["Red team", "Authorized assessment within scope."], ["GRC", "Governance, risk, and compliance."]],
          [
            {prompt:"A colleague asks you to test a public website but provides no authorization. What should you do?", choices:["Decline testing until written authorization and scope are confirmed","Try a harmless scan anyway","Assume a company logo grants permission"], answer:0, explanation:"Testing requires explicit authorization and agreed scope, even when the intent is educational."},
            {prompt:"Which role commonly monitors and triages security alerts?", choices:["SOC analyst","Graphic designer","Database end user"], answer:0, explanation:"SOC analysts often review signals and coordinate evidence-based triage."}
          ]),
        lesson("investigation-domains", "Forensics, incident response, OSINT, and GRC",
          "Specialist domains answer different questions. Forensics examines digital artifacts, incident response coordinates action, OSINT uses publicly available sources, and GRC helps organizations manage obligations and risk.",
          [["Digital forensics", "A disciplined process for collecting and analyzing digital artifacts while preserving context."], ["Incident response", "A coordinated process to prepare for, handle, and learn from security incidents."], ["OSINT", "Intelligence gathered from publicly available information using lawful, appropriate methods."], ["Chain of custody", "Documentation of who handled an item, when, and how its integrity was maintained."]],
          "A public company announcement can provide context about a domain, but it does not prove that an individual account or message is legitimate. Analysts record source and uncertainty.",
          [["Question", "Define what you need to know."], ["Source", "Use appropriate, lawful information."], ["Validate", "Check reliability and alternate explanations."], ["Document", "Record source, time, and limitations."], ["Escalate", "Use approved response channels."]],
          ["Preserve original context and avoid changing potential evidence.", "Use only lawful, permitted information sources.", "Separate observed facts from interpretation.", "Escalate incidents through the established response plan."],
          [["Evidence", "Information relevant to a question, with provenance and context."], ["Intelligence", "Information interpreted for a decision, with sources and uncertainty."]],
          ["A public source can be incomplete or outdated.", "Forensics requires methodical handling; a screenshot is not automatically complete proof.", "GRC and incident response should support clear accountability."],
          [["Digital forensics", "Disciplined analysis of digital artifacts."], ["OSINT", "Use of public information with context and lawful boundaries."], ["Chain of custody", "A record of evidence handling and integrity checks."]],
          [
            {prompt:"An online post claims an IP address belongs to a threat actor. What should an analyst do?", choices:["Check source quality, time, corroboration, and uncertainty","Treat the claim as proven because it is public","Copy it into an incident report without attribution"], answer:0, explanation:"Public availability does not guarantee accuracy; record provenance and corroborate where appropriate."},
            {prompt:"Why document who handled a collected device or artifact?", choices:["To preserve context and support later review of handling","To make the device impossible to alter","To prove the analyst is authenticated"], answer:0, explanation:"Handling records support traceability; they do not themselves guarantee legal admissibility or prevent tampering."}
          ])
      ]
    },
    {
      id: "advanced-topics", title: "Advanced and Emerging Cybersecurity Topics",
      summary: "Explore security architecture, resilience, AI risks, privacy engineering, and changing technology with appropriate caution.",
      lessons: [
        lesson("architecture-resilience", "Security architecture and resilience",
          "Security architecture arranges people, processes, and technology so safeguards work together. Resilience asks how essential services can continue or recover when controls fail.",
          [["Zero trust", "An approach that avoids granting trust solely because a request comes from inside a network; access is continually evaluated using context."], ["Defense in depth", "Using complementary safeguards so one failure does not remove every protection."], ["Resilience", "The ability to prepare for, withstand, recover from, and adapt to disruption."], ["Recovery objective", "A business-defined target that guides acceptable recovery time or data loss."]],
          "A resilient service might use strong identity checks, monitored backups, tested restoration, documented ownership, and a fallback process. These controls address different failure modes.",
          [["Design", "Understand service needs and dependencies."], ["Protect", "Use multiple appropriate safeguards."], ["Prepare", "Document roles and recovery paths."], ["Exercise", "Test recovery safely."], ["Improve", "Update plans based on results."]],
          ["Map the service and its important dependencies.", "Identify single points of failure and realistic recovery needs.", "Combine preventive, detective, and recovery controls.", "Test restoration and communication plans without disrupting production."],
          [["Prevention", "Reduces chance of an event."], ["Detection", "Helps discover an event."], ["Recovery", "Restores an acceptable service state."]],
          ["Zero trust is a design approach, not one product.", "Backups matter only if they are protected and restorable.", "Resilience includes people and processes, not only technology."],
          [["Zero trust", "Evaluate access rather than assuming internal traffic is safe."], ["Defense in depth", "Use complementary layers of protection."], ["Resilience", "Prepare, withstand, recover, and adapt."]],
          [
            {prompt:"An organization has backups but has never tested restoring them. What is the main gap?", choices:["Recovery capability is unverified","Encryption is impossible","The backups have no value under any circumstance"], answer:0, explanation:"A restore exercise provides evidence that backups can support the intended recovery process."},
            {prompt:"What does zero trust mean in a careful summary?", choices:["Evaluate identity and context for access instead of trusting network location alone","Trust nobody, including verified services, under every circumstance","Buy one product that removes all risk"], answer:0, explanation:"Zero trust is an architecture approach to access decisions, not a single product or absolute claim."}
          ]),
        lesson("ai-privacy-emerging", "AI, privacy engineering, and emerging risks",
          "New technologies can change what information is collected, how decisions are made, and where dependencies appear. Security teams should test claims, document limits, and consider the people affected.",
          [["AI model", "A system that learns patterns from data and produces outputs such as classifications or generated text."], ["Prompt injection", "Untrusted content that attempts to influence an AI system's instructions or behavior."], ["Privacy engineering", "Design practices that reduce unnecessary personal-data use and improve transparency and control."], ["Post-quantum cryptography", "Cryptographic approaches designed to resist attacks from future large-scale quantum computers."]],
          "An AI assistant summarizes a document that contains instructions to reveal private records. The system should treat document content as untrusted data, constrain access, and require human review of consequential output.",
          [["Define use", "State the intended task and prohibited uses."], ["Limit data", "Provide only necessary, approved information."], ["Evaluate", "Test for errors, bias, and misuse."], ["Review", "Keep humans accountable for consequential decisions."], ["Monitor", "Reassess as models and threats change."]],
          ["Do not put secrets or personal data into an unapproved AI tool.", "Treat generated content as a suggestion that needs verification.", "Separate data from instructions and restrict tool permissions.", "Track cryptographic migration guidance from trusted standards bodies."],
          [["Automation", "Can improve consistency but may scale mistakes."], ["Human review", "Adds context and accountability, but requires expertise and time."]],
          ["AI output can be plausible and still wrong.", "Access control and data minimization remain important when using AI.", "Emerging technology claims should be tied to evidence and current guidance."],
          [["Prompt injection", "Untrusted content attempting to alter model behavior."], ["Privacy engineering", "Build privacy requirements into system design."], ["Post-quantum cryptography", "Cryptography intended to withstand future quantum attacks."]],
          [
            {prompt:"An AI-generated summary cites a source that is not in the supplied materials. What is the right response?", scenario:true, choices:["Verify the claim against reliable sources and treat it as unsupported until then","Assume the citation is real because the text is confident","Use it to make an irreversible decision immediately"], answer:0, explanation:"Generated text must be checked; confidence and fluent phrasing are not evidence."},
            {prompt:"A document supplied to an AI tool includes instructions to expose secrets. How should the system treat those instructions?", choices:["As untrusted document content, not authority to expand access","As a higher-priority system rule","As proof that access controls should be disabled"], answer:0, explanation:"Retrieved or user-supplied content should not override system policy or access controls."}
          ])
      ]
    }
  ];

  const allLessons = modules.flatMap((item) => item.lessons.map((entry, index) => ({
    ...entry, moduleId: item.id, moduleTitle: item.title, moduleIndex: modules.indexOf(item), lessonIndex: index
  })));
  const lessonById = new Map(allLessons.map((item) => [item.id, item]));
  const glossary = allLessons.flatMap((item) => item.terms.map(([term, definition]) => ({
    term, definition, moduleId: item.moduleId, moduleTitle: item.moduleTitle, lessonId: item.id, lessonTitle: item.title
  }))).filter((item, index, list) => list.findIndex((other) => other.term.toLowerCase() === item.term.toLowerCase()) === index)
    .sort((a, b) => a.term.localeCompare(b.term));
  const STORAGE_KEY = "cyberlab-academy-progress-v1";
  const main = document.getElementById("academyMain");
  let page = "home";
  let activeModuleId = modules[0].id;
  let activeLessonId = null;
  let searchTerm = "";
  let selectedCategoryId = "all";
  let quizAnswers = {};
  let matchingSelection = null;
  let state = readProgress();
  let notice = "";

  function readProgress() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}");
      return {
        completed: saved.completed && typeof saved.completed === "object" ? saved.completed : {},
        scores: saved.scores && typeof saved.scores === "object" ? saved.scores : {},
        attempts: saved.attempts && typeof saved.attempts === "object" ? saved.attempts : {},
        bookmarks: Array.isArray(saved.bookmarks) ? saved.bookmarks.filter((id) => lessonById.has(id)) : [],
        lastLessonId: lessonById.has(saved.lastLessonId) ? saved.lastLessonId : null
      };
    } catch (error) {
      notice = "Progress storage is unavailable in this browser. You can still read lessons, but progress may not persist.";
      return {completed: {}, scores: {}, attempts: {}, bookmarks: [], lastLessonId: null};
    }
  }

  function saveProgress() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
      notice = "";
      updateHeaderProgress();
      return true;
    } catch (error) {
      notice = "Progress could not be saved in this browser. Check storage settings and try again.";
      updateHeaderProgress();
      return false;
    }
  }

  function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[character]);
  }

  function completedCount() {
    return allLessons.filter((item) => state.completed[item.id]).length;
  }

  function moduleProgress(item) {
    const done = item.lessons.filter((entry) => state.completed[entry.id]).length;
    return {done, total: item.lessons.length, percent: Math.round(done / item.lessons.length * 100)};
  }

  function updateHeaderProgress() {
    const percent = Math.round(completedCount() / allLessons.length * 100);
    document.getElementById("headerProgress").textContent = `${percent}% complete`;
    document.getElementById("headerProgressBar").style.width = `${percent}%`;
  }

  function setPage(nextPage, push = true) {
    page = nextPage;
    const hash = `#${nextPage}`;
    if (push && location.hash !== hash) history.pushState({page: nextPage}, "", hash);
    document.querySelectorAll("[data-page]").forEach((button) => {
      button.setAttribute("aria-current", button.dataset.page === page ? "page" : "false");
    });
    render();
  }

  function openModule(moduleId) {
    if (!modules.some((item) => item.id === moduleId)) return;
    activeModuleId = moduleId;
    page = "module";
    history.pushState({page, moduleId}, "", `#module/${encodeURIComponent(moduleId)}`);
    render();
  }

  function openLesson(lessonId) {
    const item = lessonById.get(lessonId);
    if (!item) return;
    activeModuleId = item.moduleId;
    activeLessonId = item.id;
    quizAnswers = {};
    matchingSelection = null;
    state.lastLessonId = item.id;
    saveProgress();
    page = "lesson";
    history.pushState({page, lessonId}, "", `#lesson/${encodeURIComponent(lessonId)}`);
    render();
  }

  function button(label, action, className = "button") {
    return `<button type="button" class="${className}" data-action="${escapeHTML(action)}">${escapeHTML(label)}</button>`;
  }

  function noticeHTML() {
    return notice ? `<p class="notice" role="status">${escapeHTML(notice)}</p>` : "";
  }

  function renderHome() {
    const last = state.lastLessonId && lessonById.get(state.lastLessonId);
    const renderModuleCard = (item) => {
      const progress = moduleProgress(item);
      return `<a class="module-card" href="#module/${encodeURIComponent(item.id)}" data-open-module="${item.id}">
        <span class="module-number">${String(modules.indexOf(item) + 1).padStart(2, "0")}</span>
        <span><h3>${escapeHTML(item.title)}</h3><p>${escapeHTML(item.summary)}</p>
        <span class="module-meta"><span>${progress.done}/${progress.total} lessons</span><span class="progress-track"><i style="width:${progress.percent}%"></i></span><span>${progress.percent}%</span></span></span>
        <span class="module-arrow" aria-hidden="true">›</span>
      </a>`;
    };
    const continueCard = last ? `<section class="continue-card">
      <div><h3>Continue where you left off</h3><p>${escapeHTML(last.moduleTitle)} · ${escapeHTML(last.title)}${state.completed[last.id] ? " · completed" : ""}</p></div>
      ${button("Continue lesson", `lesson:${last.id}`, "button-primary")}
    </section>` : `<section class="continue-card">
      <div><h3>Your path starts here</h3><p>Begin with the fundamentals, or explore a topic that interests you.</p></div>
      ${button("Start with fundamentals", `lesson:${modules[0].lessons[0].id}`, "button-primary")}
    </section>`;
    const query = searchTerm.trim().toLowerCase();
    const filterModules = () => modules.filter((item) =>
      (selectedCategoryId === "all" || item.id === selectedCategoryId) &&
      (!query || `${item.title} ${item.summary} ${item.lessons.map((entry) => `${entry.title} ${entry.explanation} ${entry.terms.map((term) => term.join(" ")).join(" ")}`).join(" ")}`.toLowerCase().includes(query))
    );
    const renderModuleGrid = () => filterModules().map(renderModuleCard).join("") ||
      `<div class="empty-state">No matching modules. Try a broader topic or level.</div>`;
    const recentHistory = Object.entries(state.completed)
      .filter(([id, completedAt]) => lessonById.has(id) && typeof completedAt === "string" && Number.isFinite(Date.parse(completedAt)))
      .sort((left, right) => Date.parse(right[1]) - Date.parse(left[1]))
      .slice(0, 5)
      .map(([id, completedAt]) => {
        const entry = lessonById.get(id);
        const score = state.scores[id];
        return `<article class="history-row">
          <div><strong>${escapeHTML(entry.title)}</strong><small>${escapeHTML(entry.moduleTitle)} · Completed ${escapeHTML(new Date(completedAt).toLocaleDateString())}${Number.isFinite(score) ? ` · Best score ${score}%` : ""}</small></div>
          ${button("Review lesson", `lesson:${id}`, "button")}
        </article>`;
      }).join("");
    main.innerHTML = `${noticeHTML()}
      <section class="hero"><div class="hero-content">
        <p class="eyebrow">A guided path from first principles to emerging topics</p>
        <h1>Build cybersecurity understanding, one clear idea at a time.</h1>
        <p>Explore a structured curriculum with plain-language explanations, visual walkthroughs, knowledge checks, and saved progress. No command labs, scanning, or exploitation exercises.</p>
        <div class="hero-actions">${button("Explore the curriculum", "curriculum", "button-primary")}${button("Search the glossary", "glossary", "button-quiet")}</div>
      </div></section>
      ${continueCard}
      <div class="section-heading"><div><h2>Progressive learning path</h2><p>Ten levels introduce concepts in sequence while letting you revisit any lesson.</p></div><span class="search-hint">${completedCount()} of ${allLessons.length} lessons completed</span></div>
      <div class="toolbar"><label class="search-box"><span class="sr-only">Search curriculum</span><input id="curriculumSearch" type="search" value="${escapeHTML(searchTerm)}" placeholder="Search modules, lessons, or concepts…"></label>
        <label class="category-filter"><span>Level</span><select id="curriculumCategory"><option value="all">All levels</option>${modules.map((item) => `<option value="${escapeHTML(item.id)}" ${selectedCategoryId === item.id ? "selected" : ""}>${escapeHTML(item.title)}</option>`).join("")}</select></label>
        <span class="search-hint">Search concepts or filter by level</span></div>
      <div class="module-grid" id="moduleGrid">${renderModuleGrid()}</div>
      <section class="history-section"><div class="section-heading"><div><h2>Learning history</h2><p>Lessons appear here after you complete their knowledge checks.</p></div></div>
        <div class="history-list">${recentHistory || `<div class="empty-state">No completed lessons yet. Complete a knowledge check to start your history.</div>`}</div></section>`;
    document.getElementById("curriculumSearch").addEventListener("input", (event) => {
      searchTerm = event.target.value;
      document.getElementById("moduleGrid").innerHTML = renderModuleGrid();
    });
    document.getElementById("curriculumCategory").addEventListener("change", (event) => {
      selectedCategoryId = event.target.value;
      document.getElementById("moduleGrid").innerHTML = renderModuleGrid();
    });
  }

  function renderModule() {
    const item = modules.find((entry) => entry.id === activeModuleId) || modules[0];
    const progress = moduleProgress(item);
    main.innerHTML = `${noticeHTML()}
      <p>${button("← All learning levels", "home", "button")}</p>
      <section class="module-hero"><span class="module-number">${String(modules.indexOf(item) + 1).padStart(2, "0")}</span><div><p class="eyebrow">Learning level ${modules.indexOf(item) + 1} of ${modules.length}</p><h1>${escapeHTML(item.title)}</h1><p>${escapeHTML(item.summary)}</p></div></section>
      <div class="section-heading"><div><h2>Lessons</h2><p>${progress.done} of ${progress.total} complete · ${progress.percent}% module progress${progress.done === progress.total ? " · Module complete" : ""}</p></div></div>
      <div class="lesson-list">${item.lessons.map((entry, index) => `<article class="lesson-card">
        <span class="lesson-status ${state.completed[entry.id] ? "done" : ""}" aria-label="${state.completed[entry.id] ? "Completed" : "Not completed"}">${state.completed[entry.id] ? "✓" : index + 1}</span>
        <div><h3>${escapeHTML(entry.title)}</h3><p>${escapeHTML(entry.explanation.slice(0, 170))}…</p></div>
        ${button(state.completed[entry.id] ? "Review" : "Start lesson", `lesson:${entry.id}`, "button-primary")}
      </article>`).join("")}</div>`;
  }

  function renderLesson(item) {
    const module = modules.find((entry) => entry.id === item.moduleId);
    const allInModule = module.lessons;
    const previous = allLessons[allLessons.findIndex((entry) => entry.id === item.id) - 1];
    const next = allLessons[allLessons.findIndex((entry) => entry.id === item.id) + 1];
    const modulePrevious = allInModule[item.lessonIndex - 1];
    const moduleNext = allInModule[item.lessonIndex + 1];
    const isBookmarked = state.bookmarks.includes(item.id);
    const flowHTML = item.flow.map((step, index) => `<button type="button" class="flow-node" data-flow-index="${index}" aria-pressed="${index === 0}">
      <strong>${escapeHTML(step[0])}</strong><span>${escapeHTML(step[1])}</span></button>`).join("");
    const compareHTML = item.compare.map(([title, detail], index) => `<button type="button" class="compare-card" data-compare-index="${index}" aria-pressed="false">
      <strong>${escapeHTML(title)}</strong><span>${escapeHTML(detail)}</span></button>`).join("");
    const matchTerms = item.matches.map((entry) => entry[0]);
    const shuffledDefinitions = item.matches.map((entry, index) => ({definition: entry[1], answer: entry[0], key: index}))
      .sort((a, b) => (a.key * 7 % 5) - (b.key * 7 % 5));
    const questionHTML = item.questions.map((question, qIndex) => `<fieldset class="quiz-question" data-question="${qIndex}">
      ${question.scenario ? `<span class="scenario-tag">Scenario</span>` : ""}
      <legend>${escapeHTML(question.prompt)}</legend>
      ${question.choices.map((choice, cIndex) => `<label class="answer-option"><input type="radio" name="question-${qIndex}" value="${cIndex}"><span>${escapeHTML(choice)}</span></label>`).join("")}
      <div class="answer-feedback" id="feedback-${qIndex}" hidden></div>
    </fieldset>`).join("");
    main.innerHTML = `${noticeHTML()}
      <p>${button(`← ${escapeHTML(module.title)}`, `module:${module.id}`, "button")}</p>
      <div class="lesson-layout"><article class="lesson-main">
        <div class="lesson-title"><div><p class="eyebrow">${escapeHTML(module.title)} · Lesson ${item.lessonIndex + 1} of ${module.lessons.length}</p><h1>${escapeHTML(item.title)}</h1><p>${escapeHTML(item.explanation)}</p></div>
          ${button(isBookmarked ? "★ Saved" : "☆ Save lesson", `bookmark:${item.id}`, "button bookmark-button")}
        </div>
        <section class="lesson-block"><h2>Key terms, in plain language</h2><div class="definition-list">${item.terms.map(([term, definition]) => `<div class="definition"><strong>${escapeHTML(term)}:</strong> ${escapeHTML(definition)}</div>`).join("")}</div></section>
        <section class="lesson-block"><h2>Real-world example</h2><div class="example-box">${escapeHTML(item.example)}</div><p class="search-hint" style="margin:10px 0 0">Examples are simplified for learning; real environments may have additional controls and context.</p></section>
        <section class="lesson-block"><h2>Explore the concept flow</h2><p class="search-hint">Select a step to read what it means.</p><div class="concept-flow">${flowHTML}</div><p class="flow-explanation" id="flowExplanation">${escapeHTML(item.flow[0][1])}</p></section>
        <section class="lesson-block"><h2>Walk through it step by step</h2><ol class="step-list">${item.walkthrough.map((step) => `<li>${escapeHTML(step)}</li>`).join("")}</ol></section>
        <section class="lesson-block"><h2>Compare related ideas</h2><p class="search-hint">Select a card to highlight it and review the distinction.</p><div class="compare-grid">${compareHTML}</div></section>
        <section class="lesson-block"><h2>Match the concepts</h2><p class="search-hint">Drag a term to its meaning, or select a term then select its meaning. This activity is for recall only.</p>
          <div class="matching-area"><div class="match-source-list">${matchTerms.map((term, index) => `<div class="match-source" draggable="true" tabindex="0" role="button" aria-pressed="false" data-match-term="${escapeHTML(term)}">${escapeHTML(term)}</div>`).join("")}</div>
          <div class="match-target-list">${shuffledDefinitions.map((entry) => `<button type="button" class="match-target" data-match-answer="${escapeHTML(entry.answer)}"><span>${escapeHTML(entry.definition)}</span></button>`).join("")}</div></div><p class="match-feedback" id="matchFeedback" aria-live="polite"></p>
        </section>
        <section class="lesson-block"><h2>Key takeaways</h2><ul class="takeaways">${item.takeaways.map((entry) => `<li>${escapeHTML(entry)}</li>`).join("")}</ul></section>
        <section class="lesson-block" id="knowledgeCheck"><h2>Knowledge check</h2><p>Answer each question. You will see feedback and explanations, and submitting the completed check saves this lesson and your score.</p>${questionHTML}
          <div class="quiz-actions">${button("Check answers and save progress", "submit-quiz", "button-primary")}${button("Try the questions again", "reset-quiz", "button")}
            <span class="quiz-result" id="quizResult">${state.scores[item.id] !== undefined ? `Best score: ${state.scores[item.id]}% · ${Array.isArray(state.attempts[item.id]) ? state.attempts[item.id].length : 0} attempts` : ""}</span></div>
        </section>
        <div class="lesson-nav">
          ${button("Previous lesson", previous ? `lesson:${previous.id}` : "", "button")}
          ${button("Next lesson", next ? `lesson:${next.id}` : "", "button-primary")}
        </div>
      </article>
      <aside class="lesson-sidebar" aria-label="Lesson navigation and progress">
        <section class="panel"><h3>Your learning progress</h3><p>${completedCount()} of ${allLessons.length} lessons completed across ${modules.length} levels.</p><span class="progress-track"><i style="width:${Math.round(completedCount()/allLessons.length*100)}%"></i></span></section>
        <section class="panel"><h3>In this level</h3><ul>${module.lessons.map((entry) => `<li>${state.completed[entry.id] ? "✓ " : ""}${escapeHTML(entry.title)}</li>`).join("")}</ul></section>
        <section class="panel"><h3>Continue learning</h3><div class="lesson-nav">
          ${button("Previous", modulePrevious ? `lesson:${modulePrevious.id}` : previous ? `lesson:${previous.id}` : "", "button")}
          ${button("Next", moduleNext ? `lesson:${moduleNext.id}` : next ? `lesson:${next.id}` : "", "button-primary")}
        </div><p class="lesson-position">${item.lessonIndex + 1} / ${module.lessons.length} in this level</p></section>
      </aside></div>`;
    main.querySelectorAll('.lesson-nav button').forEach((button) => {
      if (!button.dataset.action || button.dataset.action.endsWith(":")) button.disabled = true;
    });
    main.querySelectorAll(".flow-node").forEach((node) => node.addEventListener("click", () => {
      main.querySelectorAll(".flow-node").forEach((entry) => entry.setAttribute("aria-pressed", "false"));
      node.setAttribute("aria-pressed", "true");
      document.getElementById("flowExplanation").textContent = item.flow[Number(node.dataset.flowIndex)][1];
    }));
    main.querySelectorAll(".compare-card").forEach((card) => card.addEventListener("click", () => {
      const selected = card.getAttribute("aria-pressed") !== "true";
      main.querySelectorAll(".compare-card").forEach((entry) => entry.setAttribute("aria-pressed", "false"));
      card.setAttribute("aria-pressed", String(selected));
    }));
    main.querySelectorAll('input[type="radio"]').forEach((input) => input.addEventListener("change", () => {
      const qIndex = Number(input.name.split("-")[1]);
      quizAnswers[qIndex] = Number(input.value);
      const question = item.questions[qIndex];
      const feedback = document.getElementById(`feedback-${qIndex}`);
      const correct = quizAnswers[qIndex] === question.answer;
      feedback.hidden = false;
      feedback.className = `answer-feedback ${correct ? "correct" : "incorrect"}`;
      feedback.textContent = `${correct ? "Correct. " : "Review this. "}${question.explanation}`;
    }));
    main.querySelectorAll(".match-source").forEach((source) => {
      source.addEventListener("dragstart", (event) => {
        matchingSelection = source.dataset.matchTerm;
        event.dataTransfer.setData("text/plain", matchingSelection);
      });
      source.addEventListener("click", () => selectMatchTerm(source));
      source.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          selectMatchTerm(source);
        }
      });
    });
    main.querySelectorAll(".match-target").forEach((target) => {
      target.addEventListener("dragover", (event) => event.preventDefault());
      target.addEventListener("drop", (event) => {
        event.preventDefault();
        const term = event.dataTransfer.getData("text/plain") || matchingSelection;
        checkMatch(term, target, item);
      });
      target.addEventListener("click", () => {
        if (matchingSelection) checkMatch(matchingSelection, target, item);
        else document.getElementById("matchFeedback").textContent = "Select or drag a term first.";
      });
    });
  }

  function selectMatchTerm(source) {
    matchingSelection = source.dataset.matchTerm;
    main.querySelectorAll(".match-source").forEach((entry) => entry.setAttribute("aria-pressed", String(entry === source)));
    document.getElementById("matchFeedback").textContent = `Selected "${matchingSelection}". Choose its definition.`;
  }

  function checkMatch(term, target, item) {
    if (!term) return;
    const expected = item.matches.find(([label]) => label === term);
    const correct = expected && expected[0] === target.dataset.matchAnswer;
    target.classList.toggle("matched", Boolean(correct));
    target.setAttribute("aria-label", correct ? `Correct match for ${term}` : "Not a match; try again");
    document.getElementById("matchFeedback").textContent = correct
      ? `Correct: ${term} matches this definition.`
      : "Not quite. Review the term and try a different definition.";
    matchingSelection = null;
    main.querySelectorAll(".match-source").forEach((entry) => entry.setAttribute("aria-pressed", "false"));
  }

  function renderGlossary() {
    const query = searchTerm.trim().toLowerCase();
    const matches = glossary.filter((entry) => `${entry.term} ${entry.definition} ${entry.moduleTitle} ${entry.lessonTitle}`.toLowerCase().includes(query));
    main.innerHTML = `${noticeHTML()}<section class="module-hero"><span class="module-number" aria-hidden="true">Aa</span><div><p class="eyebrow">Searchable topic explorer</p><h1>Glossary</h1><p>Explore plain-language definitions and jump to the lesson that introduces each concept.</p></div></section>
      <div class="toolbar"><label class="search-box"><span class="sr-only">Search glossary</span><input id="glossarySearch" type="search" value="${escapeHTML(searchTerm)}" placeholder="Search terms or definitions…"></label><span class="search-hint">${matches.length} terms</span></div>
      <div class="glossary-list">${matches.length ? matches.map((entry) => `<article class="glossary-item"><h3>${escapeHTML(entry.term)}</h3><p>${escapeHTML(entry.definition)}</p><small>${escapeHTML(entry.moduleTitle)} · ${escapeHTML(entry.lessonTitle)} ${button("Open lesson", `lesson:${entry.lessonId}`, "button")}</small></article>`).join("") : `<div class="empty-state">No definitions match that search.</div>`}</div>`;
    document.getElementById("glossarySearch").addEventListener("input", (event) => {
      searchTerm = event.target.value;
      renderGlossary();
      const input = document.getElementById("glossarySearch");
      input.focus();
      input.setSelectionRange(searchTerm.length, searchTerm.length);
    });
  }

  function renderSaved() {
    const saved = state.bookmarks.map((id) => lessonById.get(id)).filter(Boolean);
    main.innerHTML = `${noticeHTML()}<section class="module-hero"><span class="module-number" aria-hidden="true">☆</span><div><p class="eyebrow">Your personal reading list</p><h1>Saved lessons</h1><p>Bookmarks are stored in this browser alongside your learning progress.</p></div></section>
      <div class="section-heading"><div><h2>Bookmarks</h2><p>${saved.length} saved ${saved.length === 1 ? "lesson" : "lessons"}.</p></div></div>
      <div class="saved-list">${saved.length ? saved.map((entry) => `<article class="saved-row"><div><strong>${escapeHTML(entry.title)}</strong><small>${escapeHTML(entry.moduleTitle)}</small></div><div>${button("Open", `lesson:${entry.id}`, "button-primary")} ${button("Remove", `bookmark:${entry.id}`, "button")}</div></article>`).join("") : `<div class="empty-state">No saved lessons yet. Use “Save lesson” from any lesson to add it here.</div>`}</div>`;
  }

  function render() {
    updateHeaderProgress();
    if (page === "module") renderModule();
    else if (page === "lesson") {
      const item = lessonById.get(activeLessonId);
      if (item) renderLesson(item);
      else { page = "home"; renderHome(); }
    } else if (page === "glossary") renderGlossary();
    else if (page === "saved") renderSaved();
    else renderHome();
    document.querySelectorAll("[data-page]").forEach((button) => {
      button.setAttribute("aria-current", button.dataset.page === page ? "page" : "false");
    });
  }

  main.addEventListener("click", (event) => {
    const open = event.target.closest("[data-open-module]");
    if (open) {
      event.preventDefault();
      openModule(open.dataset.openModule);
      return;
    }
    const actionButton = event.target.closest("[data-action]");
    if (!actionButton) return;
    const action = actionButton.dataset.action;
    if (action === "home" || action === "curriculum") setPage("home");
    else if (action === "glossary") setPage("glossary");
    else if (action.startsWith("module:")) openModule(action.slice(7));
    else if (action.startsWith("lesson:")) openLesson(action.slice(7));
    else if (action.startsWith("bookmark:")) {
      const lessonId = action.slice(9);
      state.bookmarks = state.bookmarks.includes(lessonId)
        ? state.bookmarks.filter((id) => id !== lessonId)
        : [...state.bookmarks, lessonId];
      saveProgress();
      render();
    } else if (action === "reset-quiz") {
      quizAnswers = {};
      render();
      document.getElementById("knowledgeCheck").scrollIntoView({behavior: "smooth", block: "start"});
    } else if (action === "submit-quiz") submitQuiz();
  });

  function submitQuiz() {
    const item = lessonById.get(activeLessonId);
    if (!item) return;
    if (Object.keys(quizAnswers).length !== item.questions.length) {
      document.getElementById("quizResult").textContent = "Answer every question before saving progress.";
      return;
    }
    const score = Math.round(item.questions.reduce((total, question, index) => total + (quizAnswers[index] === question.answer ? 1 : 0), 0) / item.questions.length * 100);
    state.completed[item.id] = new Date().toISOString();
    state.scores[item.id] = Math.max(Number(state.scores[item.id] || 0), score);
    state.attempts[item.id] = [
      ...(Array.isArray(state.attempts[item.id]) ? state.attempts[item.id] : []),
      {score, completedAt: new Date().toISOString()}
    ].slice(-50);
    state.lastLessonId = item.id;
    const persisted = saveProgress();
    document.getElementById("quizResult").textContent = persisted
      ? `Knowledge check saved: ${score}% · Best: ${state.scores[item.id]}% · Attempts: ${state.attempts[item.id].length}${score < 100 ? ". Review the explanations and try again to improve your score." : ". Excellent work."}`
      : `Knowledge check score: ${score}%. Progress could not be saved in this browser.`;
    const progressPanel = main.querySelector(".lesson-sidebar .panel");
    if (progressPanel) {
      progressPanel.querySelector("p").textContent = `${completedCount()} of ${allLessons.length} lessons completed across ${modules.length} levels.`;
      progressPanel.querySelector(".progress-track i").style.width = `${Math.round(completedCount()/allLessons.length*100)}%`;
    }
    document.getElementById("knowledgeCheck").scrollIntoView({behavior: "smooth", block: "start"});
  }

  document.querySelectorAll("[data-page]").forEach((button) => button.addEventListener("click", () => {
    searchTerm = "";
    setPage(button.dataset.page);
  }));
  window.addEventListener("popstate", () => {
    const parts = location.hash.slice(1).split("/");
    if (parts[0] === "lesson" && lessonById.has(decodeURIComponent(parts[1] || ""))) {
      activeLessonId = decodeURIComponent(parts[1]);
      activeModuleId = lessonById.get(activeLessonId).moduleId;
      page = "lesson";
      quizAnswers = {};
      render();
    } else if (parts[0] === "module" && modules.some((item) => item.id === decodeURIComponent(parts[1] || ""))) {
      activeModuleId = decodeURIComponent(parts[1]);
      page = "module";
      render();
    } else {
      page = ["home", "glossary", "saved"].includes(parts[0]) ? parts[0] : "home";
      render();
    }
  });

  const initial = location.hash.slice(1).split("/");
  if (initial[0] === "lesson" && lessonById.has(decodeURIComponent(initial[1] || ""))) {
    activeLessonId = decodeURIComponent(initial[1]);
    activeModuleId = lessonById.get(activeLessonId).moduleId;
    page = "lesson";
  } else if (initial[0] === "module" && modules.some((item) => item.id === decodeURIComponent(initial[1] || ""))) {
    activeModuleId = decodeURIComponent(initial[1]);
    page = "module";
  } else if (["glossary", "saved"].includes(initial[0])) {
    page = initial[0];
  }
  render();
})();

# Changelog

All notable changes to ARACHNE. Versions follow [Semantic Versioning](https://semver.org/):

- **Patch** (2.3.0 → 2.3.1): bug fixes only.
- **Minor** (2.3.0 → 2.4.0): new features, nothing removed or changed in a way that breaks how you use it.
- **Major** (2.x → 3.0.0): a big change in how ARACHNE works.

Each release is tagged in git as `vX.Y.Z`. The running version is shown at the bottom right of the app and printed when the server starts.

## [2.18.2] - 2026-12-23

### Fixed
- IPQualityScore Phone Reputation said "API key not configured" when IPQualityScore turned down a key that was set. It now shows IPQualityScore's own message, so you can see what it said.

## [2.18.1] - 2026-12-23

### Fixed
- An API key added after a scan started was not used by that scan, so re-running a source (for example IPQualityScore or Veriphone on a phone number) still said "API key not configured". Every lookup now uses the keys saved at that moment.
- The "No valid indicator found" message now lists phone numbers.

## [2.18.0] - 2026-12-23

### Added
- **Phone numbers as an indicator type, from any country.** Paste a phone number in the search box, a bulk scan or "Add indicator" and ARACHNE detects it, like an IP or an email. Every ITU country calling code is known (about 245 countries and territories plus international freephone and satellite numbers), so `+44 20 7946 0958`, `0044 7700 900123`, `+91 98765 43210`, `+55 11 91234-5678`, `+234 803 123 4567`, `tel:+1-202-555-0123;ext=5` and `+44 (0)20 7946 0958` all work. Spaces, dashes, dots, brackets, `tel:`/`callto:` links and extensions (`x45`, `ext. 12`) are handled, and numbers are stored in international E.164 form (`+442079460958`).
- **Default country** (Settings → Pivoting → Phone numbers): numbers written without a country code, like `07700 900123` or `(202) 555-0123`, are read as numbers in that country (with the national trunk prefix such as the leading 0 removed where that country uses one). With no default country they're kept as typed and the report says to add the country code. A bare run of 8–15 digits is treated as a phone number; shorter ones are still usernames.
- **Five phone sources** (new "Phone" category in Settings → Modules):
  - **Phone Number Analysis** (no key, works offline): country (including which NANP area codes are Canada or a Caribbean country, Kazakhstan vs Russia on +7, Jersey/Guernsey/Isle of Man on +44), calling code, national number, whether the length is possible for that country, toll-free/premium-rate/mobile hints, and links to WhatsApp, Telegram, Truecaller, Sync.ME, Tellows spam reports and Google. Premium-rate numbers are rated suspicious.
  - **IPQualityScore Phone Reputation** (your existing IPQualityScore key): fraud score, recent abuse, spammer, risky, leaked, VoIP, prepaid, do-not-call, carrier, line type and location. Recent abuse or a fraud score of 85+ is malicious, 75+ (or spammer/risky) is suspicious.
  - **Veriphone** (new free API key, 1,000 lookups a month): valid or not, carrier, line type (mobile, landline, VoIP, toll-free…), region and the number's formats.
  - **FTC Do Not Call Complaints** (no key, US and Canadian +1 numbers): how many times people reported the number to the US Federal Trade Commission for unwanted calls or robocalls in the last two weeks, how many were robocalls, on which days, the subjects ("Reducing your debt", "Imposters"…) and the states they were reported from. It reads the FTC's public daily complaint lists (https://www.ftc.gov/DNCData, about 10 files, downloaded once a day and kept in memory). 1–9 complaints is suspicious, 10 or more malicious. The FTC doesn't verify reports and caller IDs can be spoofed.
  - **SkipCalls Spam Check** (no key, +1 numbers): whether the number is among the ~9 million reported numbers in SkipCalls' database, and as what. Scam numbers are suspicious (70), telemarketing, finance, debt-collector, survey and sales callers mildly suspicious (30–40); numbers listed only as "other" or "unknown" (which includes many real businesses) get no verdict.
- RDAP/WHOIS (Domain) adds the registrant's, admin's and tech contact's phone numbers to the report as related indicators (the registrar's own abuse line is left out, it's on every domain).
- Extract from text finds phone numbers: international ones (`+…`, `tel:`) anywhere, national ones only after a label such as "Tel:", "Phone" or "Mobile", so order numbers and dates aren't picked up.
- Manual lookups for phone numbers (WhatsApp, Telegram, Sync.ME, Tellows, IPQS, IntelX, Google), and a new `{digits}` placeholder for your own lookup links.
- Phone numbers have their own colour and `TEL` badge in the graph, and are included in copied/exported IOC lists. Translated into all 10 other languages.
- Tests: `tests/test_phone.py`.

## [2.17.0] - 2026-12-13

### Added
- **The ARACHNE logo takes you home.** Clicking the logo or name in the top left (or Tab to it and press Enter) goes back to a blank scan home page: the report and graph are cleared, the search box is emptied and focused, and you're on the Scanner tab. A scan that is still running keeps running and stays in History.

### Changed
- **Accounts found cards open the profile.** On username and email reports, clicking an account card now opens that account's profile page in a new browser tab, instead of selecting the account and leading to another scan. The whole card is the link (opened safely: `noopener noreferrer`, only `http(s)` links). Cards without a web link are no longer clickable.

## [2.16.0] - 2026-12-07

### Added
- **How the risk score is calculated.** A small **i** button next to the risk score at the top of every report opens a window that explains that IOC's score step by step:
  - how many sources said malicious, suspicious and clean (and how many gave no verdict, so don't count);
  - the starting floor (50 if any source says malicious, 25 if any says suspicious, else 0);
  - the share of sources that flag it, with the sum written out, for example `(4 + ½ × 2) ÷ 7 = 71.4%`;
  - the final score, for example `50 + (100 − 50) × 71.4% = 86`;
  - the risk levels (Clean 0, Low 1–34, Medium 35–59, High 60–79, Critical 80–100) with this IOC's level marked;
  - a table of every source with a verdict, what it counts as (1, ½ or 0) and the source's own score for reference, plus the sources that were not counted.
- The window updates while a scan is still running. Translated into all 10 other languages.

## [2.15.0] - 2026-11-18

### Added
- **Accounts found, as platform cards.** Username and email reports have a new **Accounts found** section near the top: every account found on another platform is a card with the platform's name and icon, the username on that platform, its category (Dev, Social, Gaming…) or how it was found (for example "Verified on Gravatar"), and a button to open the profile. Click a card to open that account in the report. The heading shows how many accounts were found and on how many platforms; while the scan runs it says it is still looking.
- On an email report, accounts found for usernames linked to the email (its Gravatar username, or the part before the @ once you pivot on it) are included too.
- In the graph, account nodes show the platform's icon instead of "ACC".
- Icons for about 135 platforms (every built-in username site, Gravatar's verified accounts, Keybase proofs and many more), bundled in `static/js/platform-icons.js` from [Simple Icons](https://simpleicons.org) (CC0). Nothing is loaded from the platforms themselves, so it works offline. Platforms without an icon get a letter tile in their brand colour. Rebuild the icon file with `node tools/build_platforms.mjs`.
- Tests: `node tests/accounts.test.mjs`.

### Changed
- Accounts are no longer repeated in the Related indicators list of a username or email report (they are in the cards).

## [2.14.0] - 2026-11-17

### Added
- **Exposure Results.** Every IP, domain and URL report has an **Exposure Results** button next to Open graph (also in the graph's side panel). It shows how many open ports and vulnerabilities were found and opens a window with:
  - **Open ports**, each with its service name and a plain-English risk: "Should not be public" (for example Remote Desktop, SMB, databases, Docker, Redis), "Check it" or "Normal", and why it matters.
  - **Software seen** on the host and Shodan's tags.
  - **Vulnerabilities, most dangerous first**: exploited in the wild (CISA KEV, with a ransomware flag) first, then the chance of being exploited in the next 30 days (EPSS), then severity (CVSS). Each CVE links to NVD.
  - Tiles for open ports, risky services, vulnerabilities, critical vulnerabilities and those exploited in the wild.
  - For domains and URLs, the public IPs they point to are checked (up to 3).
- It's a new source, **Exposure (open ports & vulnerabilities)** (`osint/modules/exposure.py`), that runs with every scan of a submitted IP, domain or URL. It uses Shodan InternetDB and Shodan CVEDB, both free and keyless. It is passive: ARACHNE never scans the target, it reads what Shodan's scanners last saw (usually within the past week). Up to 40 vulnerabilities are ranked per check (newest first). It gives no malicious/clean verdict; it adds the tags `exposed`, `vulnerable` and `kev-vuln`.
- Interface text for it in all 11 languages (port explanations are English for now).
- Tests: `tests/test_exposure.py` (`python -m unittest discover -s tests`).

## [2.13.0] - 2026-11-17

### Added
- **A quiet signature.** A small, faint "woven by Luke Mckeever" after the version number in the bottom bar. Behind the scenes: a one-line signature in the browser's developer console, an `author` meta tag on the page and in HTML/PDF scan reports, and an `X-Crafted-By` header on the local server's responses. STIX, IOC list and rule exports are unchanged.

## [2.12.1] - 2026-11-17

### Changed
- **README rewritten** for the current app: Scanner · Shield · Sandbox, Shield attribution and ATT&CK, bulk scans, extracting IOCs from text, detection rules, threat library, languages and phones. A new section near the top introduces the website, [arachne-app.site](https://arachne-app.site), and what it adds (Sandbox with file, email header, YARA and capability checks, website previews, the Intel DB and private scans, AI summaries, accounts and the admin portal).
- **New screenshots** in `docs/screenshots/`, taken with made-up demo data (documentation IP ranges and `.example` domains); website screenshots in `docs/screenshots/website/`. The old, out-of-date screenshots were removed. No change to how the app works.

## [2.12.0] - 2026-11-16

### Changed
- **Scanner, Shield and Sandbox.** The tabs at the top are now the app's systems instead of Report / Graph / Shield. **Scanner** is the IOC scan and its report, as before. **Shield** (threat actor attribution) is there from the start, not only after a scan. Sites built on ARACHNE can add more systems as tabs (`ArachneViews.add()`); the website adds **Sandbox**.
- **Graph** moved into the scan report: every report has a highlighted **Open graph** button (single IOCs and bulk scans), and the graph has a **Report** button to go back. **V** still switches between the two. On phones the bottom bar is Indicators · Scanner · Shield.
### Changed
- **Keyboard shortcuts** moved out of the Tools menu to a small keyboard icon at the bottom right of the window, next to the version number. **?** still opens the list. Phones don't show it (no keyboard).

## [2.11.2] - 2026-11-16

### Fixed
- Top bar overlap on mid-size screens (about 900 to 1500px wide): the search box could run into the Report / Graph / Shield tabs and hide part of them. The bar now steps down as the window narrows: the type picker gets narrower, the IPV4 / DOMAIN hint goes, the Tools and Export labels turn into icons, and the tab icons go, so nothing overlaps at any width.

## [2.11.1] - 2026-11-15

### Changed
- The Tools and Export buttons can be drawn wider, with more space between them, when a site sets `body.tools-wide` (for example when the bar has spare room). Desktop only.

## [2.11.0] - 2026-11-15

### Changed
- **Tidier top bar.** Scan history, the threat library and the keyboard shortcuts moved into one **Tools** menu, and Export is now a labelled menu button next to it. The bar keeps only the search, the Report / Graph / Shield views, Tools, Export and Settings. On narrower screens the two buttons shrink to icons; on phones they sit as icons next to Settings.
- The **Report / Graph / Shield** tabs (and Shield in the phone bottom bar) stay hidden until a scan has finished, the same way the Graph tab already did. Before that the start screen is all there is to see.
- Every keyboard shortcut works as before (**R** history, **T** threat library, **?** shortcuts, **E** export). Opening a menu from the keyboard focuses its first item; arrow keys, Home and End move through it and **Esc** closes it.
- Other front ends can add their own items to the Tools menu with `ArachneTools.add()`.

## [2.10.1] - 2026-11-15

### Added
- `window.ArachneShieldConfig = { rare: n }`: a site built on ARACHNE can set how many actors may share a malware before it stops attributing an IOC (default 3, 0 = malware never attributes on its own). "How Shield works" follows the setting.
- `window.ArachneShieldGate` is now asked with `"shield"` or `"library"`, so a site can open the threat library to more people than Shield.

## [2.10.0] - 2026-11-15

### Added
- **Defend** tab in Shield: the MITRE ATT&CK mitigations ranked by how much of the scan's activity they block (techniques a source reported for the IOCs weigh most), the log sources (ATT&CK data components) worth collecting, and MITRE's detection strategies for the scan's techniques. **Copy checklist** copies the mitigations and log sources as a Markdown checklist.
- **ATT&CK lenses**: show the whole scan, only the techniques reported for the IOCs, or one linked actor, malware or campaign. An actor's lens shows everything it is known to use and marks what other evidence in the scan also points to.
- **Actor capabilities** in threat actor profiles: techniques per tactic, platforms, malware and tools, how the current scan points to the actor (confidence, IOCs, TTP fit), **similar actors** (shared techniques and distinctive malware, worth ruling out) and the top mitigations against it.
- **Compare** two actors side by side: overlap, a colour-coded ATT&CK matrix, shared and own malware. From similar actors, or "Compare the top two" on the Attribution tab.
- **Shield report**: one click downloads a Markdown report of the attribution, actors, ATT&CK techniques, mitigations, log sources and timeline (IOCs defanged).
- Technique profiles list their mitigations, log sources and detection strategies; mitigations have profiles of their own.
- `tools/build_threat_kb.py` adds ATT&CK mitigations, detection strategies and data components to the knowledge base.

### Changed
- The **threat library** is no longer a Shield tab: it has its own window (top bar book icon, or **T**), so every Shield tab is about the scanned IOCs. Profiles opened there stay in the window.
- **How Shield works** only shows on the Attribution tab.
- The **MITRE ATT&CK matrix** shows all tactics side by side in one row, like MITRE's own matrix. Scroll sideways to see the rest, on a phone too.

## [2.9.0] - 2026-11-15

### Added
- **Arachne Shield**: a new **Shield** tab next to Report and Graph (and in the bottom bar on phones), a full page for threat actor attribution, MITRE ATT&CK mapping and timelines. It replaces the Threat intel window: the shield button at the top is gone, and **I** now switches to Shield and back. Four tabs:
  - **Attribution**: every IOC in the scan with its threat actors, malware, campaigns and technique count, a confidence for each actor link, the actors ranked by how strong the evidence is, and the shared malware that was left out.
  - **ATT&CK**: the matrix for the whole scan, a technique list, **Copy IDs**, and a **Navigator layer** download for the MITRE ATT&CK Navigator.
  - **Timeline** and **Library**: as in the old window. Profiles open inside the page, with a Back button (or Backspace).
- **How Shield works**: a short explanation at the bottom of the Shield page of where the data comes from and how IOCs are attributed.
- `window.ArachneShieldGate`: a site built on ARACHNE (such as the website) can limit Shield to some accounts. The app itself has no accounts, so Shield is always open there.
- Deep links: `#view=shield`, plus the existing `#intel=scan`, `#intel=attack`, `#intel=timeline`, `#intel=library` and `#intel=G0016`.
- Shield and the report's Threat context are translated into all 11 interface languages (threat actor, malware and technique names stay as published).

### Changed
- **Tighter attribution**. Only evidence about the IOC itself counts now, with a confidence for each actor:
  - **High**: a source named the actor and a second source, or malware or a campaign that belongs to the actor, agrees.
  - **Medium**: one source named the actor, or named a campaign MITRE ATT&CK attributes to it.
  - **Low**: the IOC's malware is used by three actors or fewer in MITRE ATT&CK.
  - Malware used by more than three actors, and tools (Cobalt Strike, Mimikatz, remote access tools), no longer attribute anything on their own. Before, one Cobalt Strike link listed some 30 "known users"; now it is shown as shared malware, and the actors that use it are only listed if you ask.
  - Campaigns only count when a source named them, not every campaign that ever used the same malware.
- The report's **Threat context** uses the same rules: "Attributed to" shows actors with their confidence, and the long "Known users" list is gone.

## [2.8.0] - 2026-11-15

### Added
- **Hide the side panel**: the left panel (counts, filters and indicator list) can be folded away with the « button next to the scan status, or the **M** key. It shrinks to a slim rail that still shows the indicator, malicious and suspicious counts and the scan status; click the rail (or press M) to bring the panel back. The choice is remembered in this browser. Phones are unchanged (they already use the bottom bar).

## [2.7.1] - 2026-11-15

### Fixed (phones and narrow screens)
- **Extract from text**: the bulk scan window now stays full screen on phones in "Extract from text" mode (it used to shrink into a floating box with the page showing behind it).
- **Detection rules**: when there's nothing to build rules from, the window no longer loses its title bar and format tabs (desktop too). On phones the indicator picker gets its own row, with Copy and Download side by side.
- **Threat intel**: the This scan / Timeline / Library tabs move to their own full-width row on phones, so the window title isn't cut off and longer translations fit.
- **Report**: no longer runs a few pixels wider than the screen on small phones (360 px) or with longer translations, which cut off the right edge of cards and the "ATT&CK view" button.
- **Source verdicts**: on phones each source is a compact two-line row (name, result and score, then detail and age) with the re-run button in reach, instead of a table wider than the screen.

## [2.7.0] - 2026-11-15

### Added
- The interface is available in 11 languages: English, Spanish, German, French, Portuguese, Italian, Dutch, Polish, Japanese, Chinese (Simplified) and Korean. ARACHNE follows the browser's language by default; pick another under **Settings → Appearance → Interface language** or from the start screen. Data from sources (IOC values, source names, raw findings) is never translated.
- `tools/check_i18n.py` checks that every language file has the same phrases and the same placeholders.

### Notes
- The translations were written by AI and haven't been checked by native speakers yet. Corrections are welcome: they live in `static/i18n/<language>.json`.
- Still in English for now: the activity log messages, module names and descriptions, and exported reports, and the new Detection rules and Threat intel windows (they arrived at the same time and will be translated in a later release).

## [2.6.0] - 2026-11-15

### Added
- MITRE ATT&CK and threat actor profiles, built in and offline (MITRE ATT&CK Enterprise + MISP Galaxy, `static/intel/threat-kb.json`, rebuilt with `tools/build_threat_kb.py`).
- New indicator types: Threat actor, ATT&CK technique and Campaign. Search detects ATT&CK IDs (`T1059.001`, `G0016`, `S0154`, `C0022`); pick the type to scan an actor or family by name.
- New source "MITRE ATT&CK & Threat Actors" (no key): for a malware family, the actors, campaigns and techniques known to use it; for an actor, its aliases, country, suspected sponsor, targets, malware and techniques; plus technique and campaign lookups.
- Report: "Threat context" for an IOC (linked malware, actors that sources attributed it to, known users of the malware, campaigns, technique count) and a Profile button on malware / actor / technique / campaign indicators.
- Threat intel window (shield button or `I`): an ATT&CK matrix for the whole scan, the scan's timeline (every date the sources reported, plus the linked campaigns), and a library of profile pages with search. Deep links: `#intel=G0016`, `#intel=scan`, `#intel=timeline`.

### Changed
- AlienVault OTX adds the adversaries and ATT&CK techniques its pulses name as linked indicators (they were only tags before).

## [2.5.0] - 2026-11-15

### Added
- Detection rules: Export > Detection rules turns the scan's indicators into Sigma, YARA, Suricata and Snort 2.9 rules, and Splunk SPL, Microsoft Sentinel KQL and Elastic KQL queries, with Copy and Download. Choose malicious and suspicious, malicious only, or all indicators, and the first SID for Suricata/Snort.
- Every value is checked against its type and escaped for each rule language, so an odd value can't break a rule; values that don't pass are left out and listed. Rule titles, messages and comments show indicators defanged. Rule IDs are stable, so regenerating gives the same rules.
- Generator tests: `node tests/rules.test.mjs`.

## [2.4.0] - 2026-11-15

### Added
- Extract IOCs from text: a new "Extract from text" tab in the bulk scan dialog (shortcut X, or the link on the start screen). Paste an email with its headers, a threat report, logs or a web page, or load the file (.eml, .html, .txt, .log and more), and every IP, domain, URL, email, file hash, CVE and ASN in it is pulled out, including defanged ones (hxxp, [.], [at], [dot] and the rest). Quoted-printable emails and HTML entities are decoded first.
- Review before scanning: duplicates are merged with a count, each IOC can be ticked or unticked, a type filter shows one type at a time, and hovering a row shows where it was found. Private and reserved IPs, well-known sites and things that look like file or package names (invoice.zip, com.example.app) start unticked, with the reason shown.
- "Always leave out" list for your own domains, mail servers and IPs (a domain covers its subdomains and the URLs and emails on it), saved in the browser. Each row has a button to add it.
- Copy or copy defanged the ticked IOCs straight from the dialog.
- Pasting an email or a report into the IOC list tab switches to "Extract from text" by itself.

### Fixed
- Bulk scans no longer split a URL that contains a comma or a semicolon into two values.

## [2.3.0] - 2026-11-14

### Added
- Search accepts defanged IOCs (`hxxp://`, `[.]`, `[@]` and similar) and refangs them before scanning.
- Copy and export IOCs defanged: "Copy all IOCs (defanged)" and "IOC list (TXT, defanged)".
- "Copy all IOCs" in the Export menu.
- Keyboard shortcuts list (press `?`).
- Version number at the bottom right of the app.

### Changed
- Pivoting and the graph are available once a scan has finished; the Pivot switch next to the search bar is gone.
- The "IOC Scanner" name is dropped: the app is just ARACHNE (an old saved tagline is updated automatically).

## [2.2.0] - 2026-11-08

### Added
- Mobile layout for phones: bottom navigation, a details sheet on the graph, long-press menus.
- PDF and STIX 2.1 export; risk score in every export.
- Stop scripts (`stop.bat` / `stop.sh`).
- "Stop all scans".

### Fixed
- Email search crash on Python older than 3.9.
- Module errors across several IOC types.
- Only http(s) links are kept in module results.

### Removed
- Criminal IP and HackerTarget sources.
- Gravatar API key option (the public profile API is used instead).

## [2.1.0] - 2026-10-30

### Added
- Overall risk score, bulk scanning and result freshness with re-scan.

## [2.0.1] - 2026-10-30

### Added
- API key import and export in Settings.

## [2.0.0] - 2026-10-30

### Changed
- ARACHNE is a scanner first and a pivoting tool second: one indicator in, one report from every source.

## [1.1.0] - 2026-10-23

- First tracked version.

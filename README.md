# Mediroza Hospital - Black-Box Penetration Test

**Target:** medirozahospital.com  
**Type:** Black-box, authorized  
**Duration:** 5 days  
**Tester:** Networkwalks Week 4 - Student Pentest  
**Tools:** whois, WhatWeb, dnsrecon, Nmap, Burp Suite, Networkwalks Cracker, Hash Calculator

> This test was performed with written permission, on the target domain only. No social engineering. No denial-of-service. No data was altered or deleted.

---

## 1. Executive Summary

I was asked to test medirozahospital.com as an outside attacker with no prior access, and see how far I could get.

In 5 days I got in.

I bypassed the patient login, downloaded three confidential patient lab reports, cracked the passwords on all three, and then found a public database backup that exposed staff and shareholder records.

This was not a sophisticated attack. It was basic recon, one input flaw in the login form, and a backup file left in a public folder. Any one of those alone would be serious. Together, they mean a complete compromise of patient confidentiality.

The good news: the portal itself did try to check for login. The bad news: the checks around it failed.

---

## 2. Scope and Methodology

**In Scope:**
- medirozahospital.com only

**Out of Scope:**
- Social engineering
- DoS / brute-force flooding
- Any other domain, subdomain, or third-party service

**Methodology - 4 phases:**

**Phase 1 (Footprinting)**
whois, nslookup, WhatWeb, dnsrecon. I wanted to know who owned the site, what server it ran on, what DNS records were exposed, and whether a WAF was in front of it.

**Phase 2 (Scanning)**
Nmap top 100 ports + service versions. I was looking for open services that should not be public, and for version info that helps an attacker.

**Phase 3 (Exploitation)**
Manual testing of the patient login + Burp Suite Proxy / Intruder. I tested how the login handled unexpected input, watched the error messages, and then tested authentication behaviour in a controlled way.

**Phase 4 (Post-Exploitation / Data Exposure)**
Downloaded the lab reports found in the patient area, tested their PDF password protection with the Networkwalks tools, then continued enumeration for other exposed files.

![whois](images/01-whois.png)
![dnsrecon](images/02-dnsrecon.png)
![WhatWeb](images/03-whatweb.png)
![curl headers](images/04-curl-headers.png)
![nmap](images/05-nmap-scan.png)
![homepage](images/06-homepage.png)

---

## 3. Findings and Proof of Exploitation

### Finding 1 - CRITICAL: Public Database Backup via Directory Listing

**What happened:**
`/old/` and `/patient/` both returned a full directory listing. Inside `/old/` was a database backup file, freely downloadable by anyone, no login required.

**Proof (headers only, no file contents):**
- `GET /old/` → 200 OK, Index of /old/
- `GET /old/mediroza_db_backup_2019.sql` → 200 OK, Content-Type: text/x-sql, ~6.3 KB
- `GET /patient/` → 200 OK, Index of /patient/

**What was inside - structure only, values redacted:**
- `staff` table: [REDACTED] records. Fields include name, job title, department, work email, phone, national ID, monthly salary, date joined.
- `shareholders` table: [REDACTED] records. Fields include name, shareholding %.
- This satisfies Milestone 3. Full salaries and shareholder details are available in the backup, but are intentionally NOT reproduced here to avoid further exposure.

**Impact:** Full staff PII + salary data + shareholder data. Identity theft, phishing, fraud, regulatory breach.

![patient dir listing](images/16-patient-dir-listing.png)
![old dir listing](images/17-old-dir-listing.png)
![backup headers](images/18-backup-headers.png)

### Finding 2 - CRITICAL: Error-Based SQL Injection in Patient Login (Authentication Bypass)

**What happened:**
Entering unexpected characters into the patient login username field returned a verbose MySQL error message. That told me the input was going straight into a database query.

Using Burp Suite Intruder with a SQL injection wordlist provided in Week 3, one crafted login request returned `302 Found → Location: portal.php`, while normal invalid logins returned `200` with the login page again. That 302 is the bypass, I reached the authenticated portal without valid credentials.

**Proof:**
- `POST /patient/login.php` with invalid user -> 200, "Username not found"
- `POST /patient/login.php` with unexpected input -> 200, verbose `mysqli_query(): You have an error in your SQL syntax...`
- `POST /patient/login.php` with crafted input via Intruder -> 302 -> `portal.php`
- `GET /patient/portal.php` after bypass -> 200, "My lab reports" - 3 reports listed

**Impact:** Complete authentication bypass. Attacker can access any patient's lab reports.

This satisfies Milestone 1.

![login enumeration](images/07-login-enumeration.png)
![login sql error](images/08-login-sql-error.png)
![burp intruder 302](images/09-burp-intruder-302.png)
![portal my reports](images/10-portal-my-reports.png)
![downloads 3 pdfs](images/11-downloads-3-pdfs.png)
![burp history](images/15-burp-history.png)

### Finding 3 - HIGH: Weak Password Protection on Patient Lab Reports - 3 of 3 Cracked

**What happened:**
All 3 reports downloaded from the portal were password-protected PDFs. I extracted their hashes with the Hash Calculator and tested them with the Networkwalks Cracker.

**Proof:**
- Report 1: CRACKED with built-in 100-word list
- Report 2: CRACKED with built-in 100-word list
- Report 3: NOT cracked with 100-word list, CRACKED with larger instructor wordlist (JTR default, 3,556 words)

Passwords are intentionally NOT listed here.

**Impact:** PDF password protection gave a false sense of security. All 3 confidential reports were opened with a standard dictionary attack.

This satisfies Milestone 2, including the hint to try a different method when the first one fails.

![hash calculator](images/12-hash-calculator.png)
![cracker report 1](images/13-cracker-report1.png)
![cracker report 3](images/14-cracker-report3.png)

### Finding 4 - HIGH: Verbose SQL Error Disclosure

**What happened:**
The login page returned full MySQL error text including the query structure.

**Proof:**
- `POST /patient/login.php` -> 200 with `mysqli_query(): You have an error in your SQL syntax...` + table/column hints

**Impact:** Helps an attacker craft a working injection. Should never reach a user.

### Finding 5 - MEDIUM: User Enumeration on Patient Login

**What happened:**
The login told me when a username did not exist.

**Proof:**
- Invalid user -> "Username not found"
- Valid user + wrong password -> different message

**Impact:** Lets an attacker build a list of valid patient usernames for further attacks.

### Finding 6 - LOW: Information Disclosure & Email Hardening

**Proof:**
- Server header: `LiteSpeed` + version info disclosed
- `nmap` showed FTP (21), POP3 (110), IMAP (143), SMTP (25/465/587) open
- DNS: DMARC record present but `p=none` - monitoring only, no enforcement
- WAF detected: LiteSpeed WAF, but it did not block the injection

**Impact:** Easier recon for attackers, higher phishing / spoofing risk.

**What worked well - for balance:**
- `/patient/reports/` correctly returned 403 Forbidden when unauthenticated
- `/patient/portal.php` correctly redirected to login.php when unauthenticated
- The problem was not missing auth checks. It was the injection bypassing them, plus public files.

---

## 4. Risk Rating Summary

| Finding | Rating |
| --- | --- |
| Public DB Backup + Directory Listing | Critical |
| SQL Injection -> Auth Bypass | Critical |
| Weak PDF Passwords - 3 of 3 Cracked | High |
| Verbose SQL Error Disclosure | High |
| User Enumeration | Medium |
| DMARC p=none, Open Mail Ports, Server Banner | Low |

---

## 5. Recommendations and Remediation

**Fix for Critical:**

1. **Remove the backup immediately.** Delete `/old/mediroza_db_backup_2019.sql` from the web server. Move all backups outside the web root, password-protect them, encrypt them.
2. **Turn off directory listing everywhere.** In LiteSpeed / .htaccess: `Options -Indexes`. Test `/old/`, `/patient/`, and every folder.
3. **Fix the login with prepared statements.** Never build SQL from user input. Use parameterized queries / PDO prepared statements for every query. This alone fixes Finding 2 and 4.
4. **Turn off verbose errors in production.** Set `display_errors = Off`. Log errors server-side only. Return a generic "Something went wrong" to users.
5. **Force a reset + audit.** Assume the backup and portal were accessed. Reset all patient portal passwords, rotate DB credentials, review access logs for the backup file and portal.

**Fix for High / Medium:**

6. **Stop relying on PDF passwords for patient data.** Use portal-only access with MFA, short-lived signed download links, and audit logging. If PDFs must be sent, use long, random, per-patient passwords, never dictionary words.
7. **Fix login messages.** Return one generic message for all failures: "Invalid username or password." Never say "Username not found."
8. **Add rate limiting + lockout.** 5 failed logins = temporary lockout + CAPTCHA. Log all failed logins.
9. **Add a real WAF rule set.** The LiteSpeed WAF did not block the injection. Test it with a staging copy, or put ModSecurity / Cloudflare in front.

**Harden - Low:**

10. **DMARC:** Move from `p=none` to `p=quarantine`, then `p=reject` after monitoring.
11. **Close what you don't need.** If FTP / POP3 / IMAP are not used, close 21, 110, 143. Use SFTP / secure mail only.
12. **Hide server version.** Remove / minimize `Server: LiteSpeed` banner.

---

## Evidence

Use these 18. Delete the other 20+ duplicates. Crop out any PHPSESSID cookie before upload.

**Recon (6):**
1. [whois](images/01-whois.png)
2. [dnsrecon - SPF / DMARC](images/02-dnsrecon.png)
3. [WhatWeb](images/03-whatweb.png)
4. [curl -I - LiteSpeed header](images/04-curl-headers.png)
5. [nmap - open ports](images/05-nmap-scan.png)
6. [Homepage](images/06-homepage.png)

**Exploitation (6):**
7. [Burp History - `/patient/portal.php` - 302 to login](images/15-burp-history.png)
8. [Login - "Username not found" - Enumeration](images/07-login-enumeration.png)
9. [Login - Verbose SQL error (crop query, show error line only)](images/08-login-sql-error.png)
10. [Burp Intruder — one request -> 302 to portal.php (crop payload column)](images/09-burp-intruder-302.png)
11. [Portal page - "My lab reports" - blur patient names](images/10-portal-my-reports.png)
12. [Downloads folder - 3 PDFs listed](images/11-downloads-3-pdfs.png)

**Cracking (3):**
13. [Hash Calculator - Report 1](images/12-hash-calculator.png)
14. [Cracker - Report 1 CRACKED](images/13-cracker-report1.png)
15. [Cracker - Report 3 CRACKED](images/14-cracker-report3.png)

**Data Exposure (3):**
16. [`/patient/` - Directory listing](images/16-patient-dir-listing.png)
17. [`/old/` - Directory listing](images/17-old-dir-listing.png)
18. [`/old/mediroza_db_backup_2019.sql`](images/18-backup-headers.png)

---

*End of Report - Mediroza Hospital Black-Box Pentest - Networkwalks Week 4*

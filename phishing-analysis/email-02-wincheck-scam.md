# Phishing analysis - email 02

Sample: phishing_pot dataset (public), Dutch-language email, received 2 Oct 2026.

## What I checked

Headers
I opened the .eml in Notepad and ran the headers through Google Admin Toolbox.
Reading the Received lines bottom-up, the email entered Microsoft from
ip130.ip-54-38-169.eu (54.38.169.130). Everything above that is Microsoft internal.
The From domain is written with Unicode bold characters so it looks like Gazelle,
a real Dutch e-bike brand. It is not a real domain.
Reply-To is no-reply@team-Gazelle-Ebike.nl and Return-Path is info@focusguilds2012.com.
None of them match the real brand domain (gazelle.nl).
Authentication-Results was Base64 encoded, I decoded it with CyberChef:
SPF temperror (DNS timeout), DKIM none (message not signed), DMARC none.
Delivered within seconds. Microsoft put it in Junk (SCL 6).

IP
AbuseIPDB: 4 reports, 11% confidence, Caution. OVH, France. Rented hosting.

Body
Subject translates to "Check now to see if you qualify for a free reward!".
The lure is "Win a Gazelle E-bike", answer a few questions.
Logo and banner are loaded from the real gazelle.nl website so it looks legitimate.
Two tracking pixels: emailservicesnetau.com and SendGrid.

Link
Every link in the email goes to kubetweb.shop.
VirusTotal: 5/92 vendors flag it (phishing, spam, malicious).
urlscan.io: no classification, page returns 404. Inactive at time of analysis.

## Verdict
Malicious. Prize scam impersonating Gazelle.
Fake sender domain, no authentication passed, links go to a domain flagged as phishing.

## IOCs
kubetweb.shop
focusguilds2012.com
team-Gazelle-Ebike.nl
emailservicesnetau.com
54.38.169.130

## What I would do as L1
Block the domains and the IP, search and purge the email from other mailboxes,
check proxy logs for clicks, reply to the user who reported it.

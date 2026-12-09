# Phishing analysis - email 01

Sample: phishing_pot dataset (public), Dutch-language email, received 15 Apr 2026.

## What I checked

Headers
I opened the .eml in Notepad and ran the headers through Google Admin Toolbox.
Reading the Received lines bottom-up, the email entered Microsoft from
mta3.shilopar.com (51.75.86.68). Everything above that is Microsoft internal.
From is info@mail.shilopar.com but Reply-To is customer@mail.whenthefork.com,
so replies go to a different domain.
SPF, DKIM and DMARC all pass, but only for shilopar.com, which the sender owns.
Date header says 09:45 UTC, delivered 22:04 UTC (12h gap).
List-Unsubscribe and campaign IDs show it was sent with a bulk mailing tool.

IP
AbuseIPDB: 7 reports, 0% confidence. OVH, Frankfurt. Rented hosting.

Domains
VirusTotal: 0 detections for both shilopar.com and whenthefork.com.
VT had no whois for shilopar.com, so I used lookup.icann.org.
shilopar.com created 2020-08-19, whenthefork.com created 2021-03-11.
Not new domains.

Link
Submitted the button link to urlscan.io instead of opening it.
It redirects from whenthefork.com to matchmeetzone.biz/lander,
with the recipient's email address in the URL (redacted here).
The page is a dating sign-up site.

## Verdict
Malicious. Dating scam lure with a sexual hook, bulk sent.
No credential harvesting seen, but the redirect chain and the
victim tracking in the URL are enough to treat it as phishing.

## IOCs
shilopar.com
whenthefork.com
matchmeetzone.biz
51.75.86.68

## What I would do as L1
Block the 3 domains and the IP, search and purge the email from other mailboxes,
check proxy logs for clicks, reply to the user who reported it.

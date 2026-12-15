# SPL practice: digging deeper into the email logs

Same data as the main hunt (55 simulated emails for novatech.ro on 12 Dec 2026, index `email`). This time I focused on new SPL commands and used them to answer questions an L1 analyst would actually ask.

## New things I learned
- `field=*` keeps only events where the field has a value. The asterisk is a wildcard, so `sender_domain=*micros*` matches anything that contains "micros".
- `field!=value` keeps everything except that value.
- `stats values(field)` lists the unique values in each group, `stats dc(field)` counts how many different values there are.
- `sort -count` only works if there is a column called `count`, so I need `count` in my `stats`.

## Emails with attachments
```
index=email attachment=*
| stats values(attachment) by action
```
17 emails had an attachment. Among the delivered ones there was Password_Reset.htm. An .htm file opens in the browser and can hold a fake login page by itself, without any link, which is why it gets past URL filters.

## Emails from outside the company that reached the inbox
```
index=email action=Delivered sender_domain!=novatech.ro
| stats count dc(sender) values(sender)
```
38 emails from 8 different external senders.

## Which IPs sent the most emails
```
index=email
| stats count by src_ip
| sort -count
```
The top one was 10.10.5.20, a private IP, so that is the internal mail server. Second was 185.234.72.19 with 9 emails, which is the attacker.

## What the attacker IP sent
```
index=email src_ip="185.234.72.19"
| stats values(subject) by sender
```
Two different senders from the same IP: the fake Microsoft password email and a fake overdue invoice. The attacker changed the name and domain but kept the same server, so blocking the IP matters more than blocking one domain.

## Who received the fake Microsoft email
```
index=email sender_domain=micros0ft-security.com
| stats count dc(recipient) values(recipient)
```
8 emails to 8 different employees, one each. This is the list I would hand to IT for password resets.

## Finding lookalike domains
```
index=email sender_domain=*micros*
| stats count by sender_domain
```
Two domains came back: microsoftonline.com (real) and micros0ft-security.com (fake, zero instead of o). If I had searched for `*microsoft*` the fake one would not have shown up at all, so I learned to search a bit wider than I think I need to.

## Old IOCs showing up again
```
index=email action=Junk
| stats values(url_domain) by sender
```
Two link domains from my earlier phishing analyses appeared here: kubetweb.shop (Gazelle prize scam) and the Punycode version of investingplatforms.com (the fake "Höhle der Löwen" investment scam). This is what an analyst does after finding an IOC: search the SIEM to see where else it shows up.

## Which employee was targeted the most
```
index=email
| stats count dc(sender) by recipient
| sort -count
```
ana.georgescu received 9 emails from 8 different senders, including the Gazelle scam (Junk) and the fake Microsoft email (Inbox), so she is on the list to check for clicks.

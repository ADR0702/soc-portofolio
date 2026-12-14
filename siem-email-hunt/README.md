Email threat hunt in Splunk and Microsoft Sentinel
Goal
I wanted to practice the same investigation in both SIEMs I see most often in Junior SOC job ads, Splunk (SPL) and Microsoft Sentinel (KQL), using one set of email logs.

Data
I used a simulated email gateway log for a fictional company, novatech.ro: 55 emails received on 12 Dec 2026. Each row has the sender, recipient, subject, source IP, SPF/DKIM/DMARC results, spam score and what the gateway did with the email (Delivered, Junk or Quarantined). The file is here: email-logs.csv

In Splunk I uploaded the CSV into an index called email (Splunk Free license). In Sentinel I read the same file straight from GitHub with externaldata, inside a Log Analytics workspace on an Azure for Students subscription.

Hunt 1: emails that failed authentication but still reached the inbox
My question was simple: which emails failed SPF or DMARC and were still delivered to users?

SPL:

index=email (spf=fail OR dmarc=fail) action=Delivered
| table sender recipient subject spf dmarc action
KQL:

Emails
| where action == "Delivered" and (spf == "fail" or dmarc == "fail")
| project sender, recipient, subject, spf, dmarc, action
Both returned 8 emails, all from it-support@micros0ft-security.com (a zero instead of the letter o), with the subject "Action required: your password expires today" and an attachment called Password_Reset.htm. They were sent to 8 different employees in less than two minutes. This is a credential phishing campaign that got past the filter.

Without the action=Delivered filter I got 9 results. The extra one was a fake invoice from factura-online.top that the gateway had already quarantined, so nobody received it. It came from the same IP as the fake Microsoft emails, 185.234.72.19.

Hunt 2: who sent the most emails
SPL:

index=email
| stats count by sender
| sort -count


KQL:

Emails
| summarize count() by sender
| sort by count_ desc
The top sender was again it-support@micros0ft-security.com with 8 emails, more than GitHub or Microsoft's real notification addresses. Just counting by sender was enough to spot the campaign.

What I would do next
As an L1 analyst I would escalate this as a phishing incident. The attacker wants passwords, so the most urgent step is to reset the passwords and revoke active sessions for any user who clicked or opened the attachment. After that I would remove the email from all 8 mailboxes and block the domain micros0ft-security.com and the IP 185.234.72.19.

What I learned
In SPL a space between filters means AND, and I need parentheses around OR conditions.
table in SPL and project in KQL do the same thing, they choose the columns. Filters choose the rows.
In KQL == is case sensitive. action == "junk" returns nothing when the data says "Junk", and an empty result can make you think there is no attack. =~ ignores case.
stats count by and summarize count() by group rows and count them, which is a quick way to find a spike from one sender.
stats sorts alphabetically by default, so I have to sort by the count myself to see the biggest sender first.

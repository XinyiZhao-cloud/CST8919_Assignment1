# Assignment 1: Securing and Monitoring an Authenticated Flask App

**Student:** Xinyi Zhao  
**Student number:** 040953633  
**Course:** CST8919 – DevOps: Security and Compliance

This Flask app uses Auth0 SSO, runs on Azure App Service, and emits structured
security activity logs for login, protected-route access, and unauthorized access.
Azure Monitor uses a KQL query and a scheduled alert to detect a user accessing
`/protected` more than 10 times in 15 minutes.

## Project links

- **Live Azure application:** [webapp-cst8919-assignment1](https://webapp-cst8919-assignment1-esbnefckgremcth2.westus3-01.azurewebsites.net)
- **GitHub repository:** [XinyiZhao-cloud/CST8919_Assignment1](https://github.com/XinyiZhao-cloud/CST8919_Assignment1)
- **YouTube demo:** https://youtu.be/gCVkb2k9YHY 

## 1. Local setup

1. Create and activate a virtual environment, then install dependencies:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements-dev.txt
   ```
2. Copy `.env.example` to `.env`, generate `APP_SECRET_KEY` with
   `python -c "import secrets; print(secrets.token_hex(32))"`, and enter the Auth0
   application values. Never commit `.env`.
3. In the Auth0 Regular Web Application settings, add:
   - Allowed Callback URL: `http://localhost:8000/callback`
   - Allowed Logout URL: `http://localhost:8000/`
   - Allowed Web Origin: `http://localhost:8000`
4. Run `python app.py` and open `http://localhost:8000`.
5. Run tests with `pytest`.

The proxy middleware honours Azure's forwarded HTTPS headers, while local callback
URLs remain HTTP automatically.

## 2. Auth0 and Azure App Service

Create an Azure Linux Web App using Python 3.12. Deploy this repository and set
the startup command to the contents of `startup.txt`. In **Configuration →
Application settings**, add `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`,
`AUTH0_DOMAIN`, `APP_SECRET_KEY`, and `FLASK_ENV=production`. Do not place secrets
in source control.

In Auth0, add the production URLs (replace `<app-name>`):

- Callback: `https://<app-name>.azurewebsites.net/callback`
- Logout: `https://<app-name>.azurewebsites.net/`
- Web origin: `https://<app-name>.azurewebsites.net`

Enable **App Service logs → Application logging (Filesystem)**. In the App
Service **Diagnostic settings**, send `AppServiceConsoleLogs` to a Log Analytics
workspace. Allow several minutes for new logs to appear.

The deployed assignment uses these Azure resources:

- Resource group: `rg-cst8919-assignment1`
- App Service: `webapp-cst8919-assignment1`
- Runtime: Python 3.12 on Linux
- App Service plan: Free F1
- Log Analytics workspace: `law-cst8919-assignment1`
- Diagnostic setting: `send-appservice-logs`
- Alert rule: `Excessive Protected Route Access`
- Alert severity: 3 – Informational
- Action Group: email notification

## 3. Security logging

Every event is emitted as single-line JSON through Flask's logger:

- `login`: successful Auth0 callback; includes `user_id`, `email`, and UTC timestamp.
- `protected_access`: authenticated access to `/protected`; includes identity, path,
  and timestamp.
- `unauthorized_attempt`: anonymous protected access or a failed callback; warning level.

Email addresses are included because the assignment requires them. In production,
retention and access controls should treat email as personal data. Avoid logging
tokens, cookies, client secrets, or full authentication responses.

## 4. Detection query (KQL)

Run this in the connected Log Analytics workspace. It parses the JSON message,
groups by Auth0 user ID in 15-minute bins, and returns users with more than 10
protected accesses. `first_access` supplies the requested timestamp.

```kusto
AppServiceConsoleLogs
| where TimeGenerated >= ago(15m)
| extend log = parse_json(ResultDescription)
| where tostring(log.event) == "protected_access"
| summarize access_count=count(), first_access=min(TimeGenerated),
            last_access=max(TimeGenerated)
    by user_id=tostring(log.user_id), bin(TimeGenerated, 15m)
| where access_count > 10
| project user_id, timestamp=first_access, access_count, last_access
| order by access_count desc
```

If Azure prefixes the message before the JSON, replace the `extend` line with:

```kusto
| extend log = parse_json(extract(@"(\{.*\})", 1, ResultDescription))
```

## 5. Traffic simulation and alert

1. Sign in through Auth0, open `/protected`, and refresh it at least 11 times within
   15 minutes. Open `/protected` in a private browser window to generate an
   unauthorized warning.
2. Run the KQL query and confirm your `user_id` appears.
3. In Azure Monitor, create a **Log search alert rule** scoped to the Log Analytics
   workspace, paste the query, and configure:
   - Measurement: table rows / number of results
   - Operator: greater than
   - Threshold: `0`
   - Evaluation frequency: 5 minutes
   - Lookback period: 15 minutes
   - Severity: **3 – Informational/Low**
4. Create or select an Action Group and add an Email/SMS/Push/Voice notification
   with the submission email address. Enable the rule.
5. Repeat the traffic simulation, wait for evaluation, then capture the fired alert
   and email for the demo. Alert delivery can take several minutes.

The inner KQL threshold (`access_count > 10`) detects abusive users; the Azure rule
threshold (result rows > 0) fires when at least one such user exists.

## Alert verification

Azure Monitor fired the Severity 3 alert after the query detected a user above
the threshold:

![Azure Monitor fired alert](screenshots/alerts.png)

The Action Group successfully delivered the notification email. The email shows
that the query crossed the table-row threshold of 0 and returned a value of 1:

![Azure Monitor alert email](screenshots/email.png)

## YouTube demo

Replace this placeholder after uploading the public or unlisted Assignment 1
demonstration:

**Demo:** https://youtu.be/gCVkb2k9YHY

## Repository contents

- `app.py` — Flask/Auth0 app and structured audit logging
- `requirements.txt` — production packages
- `.env.example` — safe configuration template
- `startup.txt` — Azure Gunicorn startup command
- `test-app.http` — valid/invalid request examples
- `tests/test_app.py` — local logging and route tests

## Security notes

Use a unique random Flask secret, HTTPS-only cookies in Azure, Auth0 allowlists,
least-privilege Azure roles, and secret storage in Azure Key Vault for a real
production deployment. Rotate any secret accidentally exposed in logs or Git.

## Reflection

This assignment helped me understand how authentication and monitoring work together to improve application security. I successfully integrated Auth0 authentication with a Flask application, deployed it to Azure App Service, and generated structured logs for successful logins, protected-route access, and unauthorized attempts.

One of the main challenges was waiting for application logs to appear in Log Analytics. There was also a delay between generating suspicious activity and receiving the Azure Monitor alert email. Testing each component separately helped me confirm that the application logging, diagnostic settings, KQL query, Alert Rule, and Action Group were configured correctly.

The KQL query successfully detected when one authenticated user accessed `/protected` more than ten times within fifteen minutes. Azure Monitor then triggered a Severity 3 alert, and the Action Group delivered an email notification.

In a production environment, I would store secrets in Azure Key Vault, use managed identities, enable multi-factor authentication, and add rate limiting to sensitive endpoints. I would also reduce personally identifiable information in logs, define appropriate retention policies, and create additional detection rules for repeated unauthorized attempts or suspicious activity from the same IP address.

Overall, this assignment gave me practical experience connecting identity, application logging, cloud monitoring, threat detection, and automated alerting in a complete DevSecOps workflow.

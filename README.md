<<<<<<< HEAD
# MAATDS Frontend

React + Vite starter project for the Multi-Agent AI Threat Detection System.

## Run the project

1. Open this folder in VS Code.
2. Open Terminal > New Terminal.
3. Run:

   ```bash
   npm install
   npm run dev
   ```

4. Open the local URL shown in the terminal (usually http://localhost:5173).

## Notes

- `src/` contains the React application.
- `.env` contains the backend API base URL. Update it when your backend teammate confirms the URL.
- `node_modules/` and `dist/` are generated folders. They are intentionally not included in this ZIP.
=======
# MAATDS – Multi-Agent AI Threat Detection System

## 1. Project Overview
MAATDS is a centralized security monitoring and threat analysis system designed for small organizations with limited cybersecurity resources. It integrates security tools with AI agents to help analysts detect, investigate, and assess potential threats through a single dashboard.

## 2. Project Objectives
- Provide centralized security monitoring.
- Collect and organize security alerts.
- Investigate alerts using relevant logs and evidence.
- Analyze threat severity and risk levels.
- Identify potential false positives.
- Recommend response actions to support security analysts.

## 3. Main Modules

**Frontend Development**
- Develop the SOC dashboard.
- Display alerts, incidents, and risk analysis.
- Provide case management and reporting interfaces.

**Backend Development**
- Develop REST APIs.
- Manage data exchange between system components.
- Handle authentication, alerts, and cases.

**Wazuh Integration**
- Configure Wazuh for security monitoring.
- Review and configure detection rules.
- Collect and integrate security alerts.

**Multi-Agent AI System**
- **Detection Agent:** Processes and identifies suspicious alerts.
- **Investigation Agent:** Collects evidence and investigates alerts.
- **Risk Analysis Agent:** Evaluates threat severity and possible false positives.
- **Response Agent:** Recommends actions for analyst approval.

## 4. Technology Stack
- **Frontend:** React.js, Material UI
- **Backend:** Node.js, Express.js
- **AI Agents:** Python, FastAPI, LLM API
- **Security Monitoring:** Wazuh
- **Database:** PostgreSQL
- **Deployment:** Docker

## 5. Team Responsibilities
- **Ayesha – Frontend Development**
- **Noman – Backend Development**
- **Dua – Wazuh Configuration and Security Integration**
- **Waniya – AI Agent Development and Integration**

## 6. System Workflow
1. Collect security alerts from integrated tools.
2. Process and organize incoming alerts.
3. Investigate alerts using AI agents.
4. Analyze threat severity and risk.
5. Generate recommended response actions.
6. Display findings on the SOC dashboard.
7. Allow analysts to review and approve or reject recommendations.

## 7. Project Scope
The system focuses on centralized security monitoring, alert investigation, risk analysis, and analyst-assisted response. Potential integrations include Wazuh, Suricata, and AWS CloudTrail, depending on project feasibility.

## 8. Project Status
**Currently Under Development**

## 9. Important Note
MAATDS is designed to assist security analysts, not replace their decisions. Response actions will require analyst review and approval; the system will not automatically block or remediate threats.
>>>>>>> b4c206573443cb9ba44e588a99a17eea99b38140

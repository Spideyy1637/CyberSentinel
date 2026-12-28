# CyberSentinel - Phishing Detection Web Application

A complete phishing detection system built with a microservices architecture. It uses a React frontend, a Node.js API Gateway, and a Python Flask ML Service to analyze URLs and predict whether they are safe, suspicious, or dangerous.

## Architecture
- **Frontend**: React (Vite) + Tailwind CSS
- **API Gateway**: Node.js + Express (Rate limiting, SSRF protection, CORS)
- **ML Service**: Python + Flask + Scikit-learn (Feature extraction and prediction)

## Setup Instructions

1. **Clone the repository** (if applicable) and navigate to the project root:
   ```bash
   cd phishing-detector
   ```

2. **Setup and Run ML Service**:
   ```bash
   cd ml-service
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r requirements.txt
   
   # Train the model (if you haven't already):
   # python ../dataset/generate_dataset.py
   # python train_model.py
   
   # Start the ML Service
   python app.py
   ```

3. **Setup and Run API Gateway (in a new terminal)**:
   ```bash
   cd server
   npm install
   npm start
   ```

4. **Setup and Run Frontend (in a new terminal)**:
   ```bash
   cd client
   npm install
   npm run dev
   ```

3. **Access the application**:
   - Frontend: `http://localhost:5173`
   - Node API Gateway: `http://localhost:3000`
   - ML Service: `http://localhost:5000`

## Features Extracted
- URL length
- Number of dots
- Presence of '@'
- Presence of '-'
- HTTPS usage
- IP address instead of domain
- Number of subdomains
- Suspicious keywords (login, verify, secure, update, account, bank)
- WHOIS domain age
- Domain registration length

## Security
- The Node.js API Gateway uses `helmet` for HTTP headers.
- Input validation and sanitization.
- SSRF protection by blocking internal IP ranges and localhost.
- Rate limiting to prevent abuse.

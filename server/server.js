const express = require('express');
const axios = require('axios');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const mongoose = require('mongoose');
const Scan = require('./models/Scan');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const ML_SERVICE_URL = process.env.ML_SERVICE_URL || 'http://localhost:5000/predict';
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/cybersentinel';

// --- Connect to MongoDB ---
mongoose.connect(MONGO_URI)
  .then(() => console.log('Connected to MongoDB'))
  .catch(err => console.warn('MongoDB not connected (history disabled):', err.message));

// --- Security Middleware ---
app.use(helmet());
app.use(cors());
app.use(express.json());

// Rate Limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: 'Too many requests from this IP, please try again after 15 minutes.'
});
app.use('/api/', limiter);

// --- Validation Utils ---
const normalizeUrl = (string) => {
  const trimmed = (string || '').trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
};

const isValidUrl = (string) => {
  try {
    const url = new URL(normalizeUrl(string));
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    // Reject bare words like "not-a-url" unless localhost/IPv6
    if (!url.hostname.includes('.') && url.hostname !== 'localhost' && !url.hostname.startsWith('[')) {
      return false;
    }
    return true;
  } catch (err) {
    return false;
  }
};

const isInternalIp = (hostname) => {
  const normalized = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const internalPrefixes = ['localhost', '127.', '10.', '192.168.', '169.254.', '0.0.0.0', '::1'];
  if (internalPrefixes.some(prefix => normalized === prefix || normalized.startsWith(prefix))) {
    return true;
  }
  // 172.16.0.0 - 172.31.255.255
  const match172 = normalized.match(/^172\.(\d{1,3})\./);
  if (match172) {
    const secondOctet = parseInt(match172[1], 10);
    if (secondOctet >= 16 && secondOctet <= 31) return true;
  }
  return false;
};

// --- Routes ---

// Analyze a URL
app.post('/api/analyze', async (req, res) => {
  try {
    const { url: rawUrl } = req.body;
    const url = (rawUrl || '').trim();

    if (!url) return res.status(400).json({ error: 'URL is required.' });

    let parsedUrl;
    try {
      parsedUrl = new URL(normalizeUrl(url));
    } catch (e) {
      return res.status(400).json({ error: 'Invalid URL format.' });
    }

    if (!isValidUrl(parsedUrl.href)) return res.status(400).json({ error: 'Invalid URL format.' });
    if (isInternalIp(parsedUrl.hostname)) {
      return res.status(403).json({ error: 'Analysis of internal network addresses is forbidden.' });
    }

    try {
      const mlResponse = await axios.post(ML_SERVICE_URL, { url: parsedUrl.href }, { timeout: 20000 });
      const data = mlResponse.data;

      // Persist to MongoDB (non-blocking, best-effort)
      if (mongoose.connection.readyState === 1) {
        Scan.create({
          url: data.url,
          prediction: data.prediction,
          risk_level: data.risk_level,
          risk_score: data.risk_score,
          confidence: data.confidence,
          feature_flags: data.feature_flags || [],
          ssl_info: data.ssl_info || null,
          features: data.features || null,
          shap_values: data.shap_values || null,
        }).catch(err => console.warn('Failed to save scan:', err.message));
      }

      return res.status(200).json(data);

    } catch (mlError) {
      console.error('ML Service Error:', mlError.message);
      if (mlError.response) {
        return res.status(502).json({
          error: 'ML Service responded with an error.',
          details: mlError.response.data?.error || 'Unknown ML Service error'
        });
      } else if (mlError.request) {
        return res.status(504).json({ error: 'ML Service timeout or unavailable.' });
      } else {
        return res.status(500).json({ error: 'Internal error communicating with ML service.' });
      }
    }

  } catch (error) {
    console.error('API Gateway Error:', error.message);
    return res.status(500).json({ error: 'An unexpected error occurred.' });
  }
});

// Get scan history
app.get('/api/history', async (req, res) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(503).json({ error: 'Database not connected.' });
    }
    const limit = Math.min(parseInt(req.query.limit) || 50, 100);
    const scans = await Scan.find({})
      .sort({ createdAt: -1 })
      .limit(limit)
      .select('-__v');
    return res.status(200).json(scans);
  } catch (error) {
    return res.status(500).json({ error: 'Failed to retrieve history.' });
  }
});

// Health check
app.get('/health', (req, res) => {
  res.status(200).json({
    status: 'API Gateway is running',
    mongodb: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
  });
});

app.listen(PORT, () => {
  console.log(`API Gateway running on port ${PORT}`);
  console.log(`ML Service URL: ${ML_SERVICE_URL}`);
});

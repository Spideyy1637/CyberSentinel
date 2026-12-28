const request = require('supertest');
const express = require('express');
const axios = require('axios');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');

// Mock axios
jest.mock('axios');

// App setup (similar to server.js but mocked for testing)
const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

const normalizeUrl = (string) => {
    const trimmed = (string || '').trim();
    return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
};

const isValidUrl = (string) => {
    try {
        const url = new URL(normalizeUrl(string));
        if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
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
    const match172 = normalized.match(/^172\.(\d{1,3})\./);
    if (match172) {
        const secondOctet = parseInt(match172[1], 10);
        if (secondOctet >= 16 && secondOctet <= 31) return true;
    }
    return false;
};

app.post('/api/analyze', async (req, res) => {
    try {
        const { url } = req.body;
        if (!url) return res.status(400).json({ error: 'URL is required.' });

        let parsedUrl;
        try {
            parsedUrl = new URL(normalizeUrl(url));
        } catch (e) {
            return res.status(400).json({ error: 'Invalid URL format.' });
        }

        if (!isValidUrl(parsedUrl.href)) return res.status(400).json({ error: 'Invalid URL format.' });
        if (isInternalIp(parsedUrl.hostname)) return res.status(403).json({ error: 'Analysis of internal network addresses is forbidden.' });

        try {
            const mlResponse = await axios.post('http://localhost:5000/predict', { url: parsedUrl.href });
            return res.status(200).json(mlResponse.data);
        } catch (mlError) {
            if (mlError.response) {
                return res.status(502).json({ error: 'ML Service responded with an error.' });
            } else {
                return res.status(504).json({ error: 'ML Service timeout or unavailable.' });
            }
        }
    } catch (error) {
        return res.status(500).json({ error: 'An unexpected error occurred.' });
    }
});

// Tests
describe('API Gateway Tests', () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });

    it('should validate empty URL', async () => {
        const res = await request(app).post('/api/analyze').send({});
        expect(res.statusCode).toEqual(400);
        expect(res.body.error).toBe('URL is required.');
    });

    it('should validate incorrect URL format', async () => {
        const res = await request(app).post('/api/analyze').send({ url: 'not-a-url' });
        expect(res.statusCode).toEqual(400);
        expect(res.body.error).toBe('Invalid URL format.');
    });

    it('should block local/internal IP addresses (SSRF Protection)', async () => {
        const res = await request(app).post('/api/analyze').send({ url: 'http://127.0.0.1/admin' });
        expect(res.statusCode).toEqual(403);
        expect(res.body.error).toBe('Analysis of internal network addresses is forbidden.');
    });

    it('should successfully pass to ML service for valid URLs', async () => {
        // Mock ML Service success
        const mockReponse = { data: { prediction: 'safe', risk_score: 0.1 } };
        axios.post.mockResolvedValue(mockReponse);

        const res = await request(app).post('/api/analyze').send({ url: 'https://google.com' });
        expect(res.statusCode).toEqual(200);
        expect(res.body.prediction).toBe('safe');
    });

    it('should default bare URLs to https and preserve explicit http', async () => {
        axios.post.mockResolvedValue({ data: { prediction: 'inconclusive', risk_level: 'Inconclusive' } });

        await request(app).post('/api/analyze').send({ url: 'bit.ly/42uV1Ns' });
        expect(axios.post).toHaveBeenLastCalledWith(
            'http://localhost:5000/predict',
            { url: 'https://bit.ly/42uV1Ns' }
        );

        await request(app).post('/api/analyze').send({ url: 'http://example.com' });
        expect(axios.post).toHaveBeenLastCalledWith(
            'http://localhost:5000/predict',
            { url: 'http://example.com/' }
        );
    });

    it('should handle ML service timeouts/failures gracefully', async () => {
        // Mock ML Service failure
        axios.post.mockRejectedValue(new Error('Network error'));

        const res = await request(app).post('/api/analyze').send({ url: 'http://example.com' });
        expect(res.statusCode).toEqual(504);
    });
});

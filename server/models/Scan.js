const mongoose = require('mongoose');

const ScanSchema = new mongoose.Schema({
    url: { type: String, required: true },
    prediction: { type: String, required: true },
    risk_level: { type: String, required: true },
    risk_score: { type: Number, required: true },
    confidence: { type: String, required: true },
    feature_flags: [String],
    ssl_info: { type: mongoose.Schema.Types.Mixed, default: null },
    features: { type: mongoose.Schema.Types.Mixed, default: null },
    shap_values: { type: mongoose.Schema.Types.Mixed, default: null },
}, { timestamps: true });

module.exports = mongoose.model('Scan', ScanSchema);

import { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import {
    Shield,
    ShieldCheck,
    ShieldAlert,
    ShieldX,
    AlertTriangle,
    HelpCircle,
    Loader2,
    Search,
    Activity,
    BarChart2,
    Clock,
    Database,
    Lock,
    Info,
    Copy,
    Check,
    Link2,
} from 'lucide-react';
import FeatureChart from './components/FeatureChart';
import './index.css';

const API_BASE_URL = (
    import.meta.env.VITE_API_BASE_URL || 'http://localhost:3000'
).replace(/\/$/, '');

const API_URL = `${API_BASE_URL}/api/analyze`;
const HISTORY_URL = `${API_BASE_URL}/api/history`;

// ── Semantic Status Meta ──────────────────────────────────────────────
const STATUS_META = {
    safe: {
        label: 'Safe',
        text: 'text-[#22c55e]',
        bg: 'bg-[#22c55e]/10',
        border: 'border-[#22c55e]/30',
        topBorder: 'border-t-[#22c55e]',
        bar: 'bg-[#22c55e]',
        dot: 'bg-[#22c55e]',
        Icon: ShieldCheck,
    },
    suspicious: {
        label: 'Suspicious',
        text: 'text-[#f59e0b]',
        bg: 'bg-[#f59e0b]/10',
        border: 'border-[#f59e0b]/30',
        topBorder: 'border-t-[#f59e0b]',
        bar: 'bg-[#f59e0b]',
        dot: 'bg-[#f59e0b]',
        Icon: AlertTriangle,
    },
    dangerous: {
        label: 'Dangerous',
        text: 'text-[#ef4444]',
        bg: 'bg-[#ef4444]/10',
        border: 'border-[#ef4444]/30',
        topBorder: 'border-t-[#ef4444]',
        bar: 'bg-[#ef4444]',
        dot: 'bg-[#ef4444]',
        Icon: ShieldAlert,
    },
    inconclusive: {
        label: 'Inconclusive',
        text: 'text-[#38bdf8]',
        bg: 'bg-[#38bdf8]/10',
        border: 'border-[#38bdf8]/30',
        topBorder: 'border-t-[#38bdf8]',
        bar: 'bg-[#38bdf8]',
        dot: 'bg-[#38bdf8]',
        Icon: HelpCircle,
    },
    unknown: {
        label: 'Unknown',
        text: 'text-[#94a3b8]',
        bg: 'bg-[#171e27]',
        border: 'border-[#2d3b4e]',
        topBorder: 'border-t-[#2d3b4e]',
        bar: 'bg-[#64748b]',
        dot: 'bg-[#64748b]',
        Icon: HelpCircle,
    },
};

const getStatusMeta = (level) => STATUS_META[(level || '').toLowerCase()] || STATUS_META.unknown;

const formatRiskScore = (score) =>
    typeof score === 'number' && !Number.isNaN(score) ? `${(score * 100).toFixed(1)}%` : 'N/A';

// ── Animated Risk Score ───────────────────────────────────────────────
function AnimatedRiskScore({ score, className }) {
    const valid = typeof score === 'number' && !Number.isNaN(score);
    const targetPct = valid ? Math.max(0, Math.min(100, score * 100)) : 0;
    const [displayPct, setDisplayPct] = useState(targetPct);

    useEffect(() => {
        if (!valid) return;
        const reduced =
            typeof window !== 'undefined' &&
            window.matchMedia &&
            window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (reduced) {
            setDisplayPct(targetPct);
            return;
        }

        let frame;
        const duration = 380;
        const start = performance.now();
        const tick = (now) => {
            const progress = Math.min(1, (now - start) / duration);
            const eased = 1 - Math.pow(1 - progress, 3);
            setDisplayPct(targetPct * eased);
            if (progress < 1) frame = requestAnimationFrame(tick);
        };
        setDisplayPct(0);
        frame = requestAnimationFrame(tick);
        return () => cancelAnimationFrame(frame);
    }, [targetPct, valid]);

    return (
        <p className={className}>
            {valid ? `${displayPct.toFixed(1)}%` : 'N/A'}
        </p>
    );
}

const timeAgo = (d) => {
    const s = Math.max(0, Math.floor((new Date() - new Date(d)) / 1000));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
};

// ── SSL Card ──────────────────────────────────────────────────────────
function SSLCard({ ssl }) {
    if (!ssl) {
        return (
            <div className="rounded-lg border border-[#1f2937] bg-[#171e27] p-3.5 text-xs text-[#94a3b8]">
                No SSL certificate data available for this scan.
            </div>
        );
    }

    let Icon = ShieldCheck;
    let label = 'Valid SSL Certificate';
    let detail = ssl.issuer ? `Issued by ${ssl.issuer}` : 'Certificate verified';
    let tone = 'bg-[#22c55e]/10 border-[#22c55e]/30 text-[#22c55e]';

    if (ssl.error) {
        Icon = ShieldX;
        label = 'SSL Verification Failed';
        detail = ssl.error;
        tone = 'bg-[#171e27] border-[#2d3b4e] text-[#cbd5e1]';
    } else if (ssl.expired) {
        Icon = ShieldX;
        label = 'Certificate Expired';
        detail = ssl.not_after ? `Expired on ${ssl.not_after}` : 'SSL certificate has expired';
        tone = 'bg-[#ef4444]/10 border-[#ef4444]/30 text-[#ef4444]';
    } else if (ssl.domain_match === false) {
        Icon = AlertTriangle;
        label = 'Domain Mismatch';
        detail = `Certificate issued to: ${ssl.subject || 'unknown host'}`;
        tone = 'bg-[#f59e0b]/10 border-[#f59e0b]/30 text-[#f59e0b]';
    } else if (typeof ssl.days_remaining === 'number' && ssl.days_remaining < 30) {
        Icon = AlertTriangle;
        label = 'Expiring Soon';
        detail = `${ssl.days_remaining} day${ssl.days_remaining === 1 ? '' : 's'} remaining`;
        tone = 'bg-[#f59e0b]/10 border-[#f59e0b]/30 text-[#f59e0b]';
    } else if (typeof ssl.days_remaining === 'number') {
        detail = `${detail} · ${ssl.days_remaining} days remaining`;
    }

    return (
        <div className={`flex items-start gap-3 rounded-lg border p-3.5 ${tone}`}>
            <Icon className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="min-w-0">
                <p className="text-sm font-semibold">{label}</p>
                <p className="text-xs opacity-85 mt-0.5 break-words">{detail}</p>
            </div>
        </div>
    );
}

// ── KPI Stat Card ─────────────────────────────────────────────────────
function StatCard({ label, value, colorClass = 'text-[#e6edf3]' }) {
    return (
        <div className="cs-panel rounded-xl p-4">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748b]">{label}</p>
            <p className={`text-2xl font-bold font-mono mt-1.5 ${colorClass}`}>{value}</p>
        </div>
    );
}

// ── Recent Scan Row ───────────────────────────────────────────────────
function RecentScanRow({ item, onSelect }) {
    const meta = getStatusMeta(item.result?.risk_level);
    return (
        <button
            type="button"
            onClick={onSelect}
            className="w-full text-left flex items-center gap-3.5 px-4 py-3 hover:bg-[#171e27] transition-colors border-b border-[#1f2937] last:border-b-0 cursor-pointer"
        >
            <span className={`w-2 h-2 rounded-full shrink-0 ${meta.dot}`} />
            <div className="flex-1 min-w-0">
                <p className="text-sm font-mono text-[#e6edf3] truncate">{item.url}</p>
                <p className="text-xs text-[#64748b] mt-0.5 flex items-center gap-1">
                    <Clock className="w-3 h-3" /> {timeAgo(item.time)}
                </p>
            </div>
            <div className="flex items-center gap-3 shrink-0">
                <span className={`text-xs font-semibold px-2.5 py-1 rounded-full border ${meta.bg} ${meta.border} ${meta.text}`}>
                    {meta.label}
                </span>
                <span className="hidden sm:inline text-xs font-mono text-[#94a3b8] w-12 text-right">
                    {formatRiskScore(item.result?.risk_score)}
                </span>
            </div>
        </button>
    );
}

// ── Overview Section ──────────────────────────────────────────────────
function OverviewSection({ history }) {
    const total = history.length;
    const counts = history.reduce(
        (acc, h) => {
            const key = (h.result?.risk_level || '').toLowerCase();
            if (key === 'safe') acc.safe += 1;
            else if (key === 'suspicious') acc.suspicious += 1;
            else if (key === 'dangerous') acc.dangerous += 1;
            else if (key === 'inconclusive') acc.inconclusive += 1;
            else acc.other += 1;
            return acc;
        },
        { safe: 0, suspicious: 0, dangerous: 0, inconclusive: 0, other: 0 }
    );

    const validScores = history
        .map((h) => h.result?.risk_score)
        .filter((s) => typeof s === 'number' && !Number.isNaN(s));
    const avg = validScores.length
        ? `${((validScores.reduce((a, b) => a + b, 0) / validScores.length) * 100).toFixed(1)}%`
        : '0.0%';

    const bars = [
        { label: 'Safe', count: counts.safe, color: 'bg-[#22c55e]', text: 'text-[#22c55e]' },
        { label: 'Suspicious', count: counts.suspicious, color: 'bg-[#f59e0b]', text: 'text-[#f59e0b]' },
        { label: 'Inconclusive', count: counts.inconclusive, color: 'bg-[#38bdf8]', text: 'text-[#38bdf8]' },
        { label: 'Dangerous', count: counts.dangerous, color: 'bg-[#ef4444]', text: 'text-[#ef4444]' },
    ];

    return (
        <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                <StatCard label="Total Scans" value={total} />
                <StatCard label="Safe" value={counts.safe} colorClass="text-[#22c55e]" />
                <StatCard label="Suspicious" value={counts.suspicious} colorClass="text-[#f59e0b]" />
                <StatCard label="Inconclusive" value={counts.inconclusive} colorClass="text-[#38bdf8]" />
                <StatCard label="Dangerous" value={counts.dangerous} colorClass="text-[#ef4444]" />
                <StatCard label="Avg Risk" value={avg} colorClass="text-[#06b6d4]" />
            </div>

            <div className="cs-panel rounded-xl p-5 sm:p-6">
                <h3 className="text-sm font-semibold text-[#e6edf3] mb-4 flex items-center gap-2">
                    <BarChart2 className="w-4 h-4 text-[#06b6d4]" /> Classification Distribution
                </h3>
                {total === 0 ? (
                    <p className="text-sm text-[#64748b] py-6 text-center">
                        No scan data yet. Analyze a URL above to populate statistics.
                    </p>
                ) : (
                    <div className="space-y-3.5">
                        {bars.map((b) => {
                            const pct = total ? (b.count / total) * 100 : 0;
                            return (
                                <div key={b.label}>
                                    <div className="flex justify-between items-center text-xs mb-1.5">
                                        <span className={`font-semibold ${b.text}`}>{b.label}</span>
                                        <span className="font-mono text-[#94a3b8]">
                                            {b.count} ({pct.toFixed(0)}%)
                                        </span>
                                    </div>
                                    <div className="w-full h-2 rounded-full bg-[#171e27] overflow-hidden">
                                        <div
                                            className={`h-full rounded-full transition-all duration-300 ${b.color}`}
                                            style={{ width: `${b.count > 0 ? Math.max(pct, 2) : 0}%` }}
                                        />
                                    </div>
                                </div>
                            );
                        })}
                        {counts.other > 0 && (
                            <p className="text-xs text-[#64748b] pt-1">
                                Includes {counts.other} legacy record{counts.other === 1 ? '' : 's'} with unrecognized status.
                            </p>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}

// ── Main App ──────────────────────────────────────────────────────────
export default function App() {
    const [url, setUrl] = useState('');
    const [loading, setLoading] = useState(false);
    const [result, setResult] = useState(null);
    const [error, setError] = useState(null);
    const [history, setHistory] = useState([]);
    const [dbStatus, setDbStatus] = useState(null);
    const [activeSection, setActiveSection] = useState('scanner');
    const [copied, setCopied] = useState(false);
    const [barReady, setBarReady] = useState(false);

    useEffect(() => {
        if (!result) {
            setBarReady(false);
            return;
        }
        const id = requestAnimationFrame(() => setBarReady(true));
        return () => cancelAnimationFrame(id);
    }, [result]);

    const scannerRef = useRef(null);
    const recentRef = useRef(null);
    const overviewRef = useRef(null);

    useEffect(() => {
        axios.get(HISTORY_URL)
            .then((res) => {
                const dbHistory = res.data.map((s) => ({
                    url: s.url,
                    result: s,
                    time: s.createdAt,
                }));
                setHistory(dbHistory);
                setDbStatus('connected');
            })
            .catch(() => setDbStatus('disconnected'));
    }, []);

    const scrollTo = (ref, section) => {
        setActiveSection(section);
        ref.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    };

    const validate = (s) => {
        try {
            new URL(s.startsWith('http') ? s : `http://${s}`);
            return true;
        } catch {
            return false;
        }
    };

    const handleAnalyze = async (e) => {
        e.preventDefault();
        const cleanUrl = url.trim();
        if (!cleanUrl) {
            setError('Please enter a URL to analyze.');
            return;
        }
        if (!validate(cleanUrl)) {
            setError('Invalid URL format (e.g., example.com or https://example.com).');
            return;
        }

        setLoading(true);
        setError(null);
        setResult(null);
        const fmt = cleanUrl.startsWith('http') ? cleanUrl : `http://${cleanUrl}`;

        try {
            const { data } = await axios.post(API_URL, { url: fmt });
            setResult(data);
            setHistory((prev) => [{ url: fmt, result: data, time: new Date() }, ...prev].slice(0, 50));
        } catch (err) {
            if (err.response) setError(err.response.data.error || 'Service returned an error.');
            else if (err.request) setError('Cannot connect to the API Gateway. Ensure backend services are running.');
            else setError('Unexpected error. Please try again.');
        } finally {
            setLoading(false);
        }
    };

    const handleCopyUrl = async (text) => {
        try {
            await navigator.clipboard.writeText(text);
            setCopied(true);
            setTimeout(() => setCopied(false), 1800);
        } catch {
            setCopied(false);
        }
    };

    const navBtn = (section) =>
        `px-3 py-1.5 rounded-md text-xs sm:text-sm font-medium transition-colors cursor-pointer ${
            activeSection === section
                ? 'bg-[#171e27] text-[#e6edf3] border border-[#2d3b4e]'
                : 'text-[#94a3b8] hover:text-[#e6edf3] hover:bg-[#11161d] border border-transparent'
        }`;

    const resultMeta = result ? getStatusMeta(result.risk_level) : null;
    const ResultIcon = resultMeta?.Icon;
    const scorePct =
        result && typeof result.risk_score === 'number'
            ? Math.max(2, Math.min(100, result.risk_score * 100))
            : 0;

    return (
        <div className="min-h-screen bg-[#0b0f14] text-[#e6edf3] flex flex-col">
            {/* Sticky Top Bar */}
            <header className="sticky top-0 z-50 bg-[#0b0f14]/95 border-b border-[#1f2937]">
                <div className="max-w-5xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-3">
                    <button
                        type="button"
                        onClick={() => scrollTo(scannerRef, 'scanner')}
                        className="flex items-center gap-2.5 text-left cursor-pointer shrink-0"
                    >
                        <div className="w-8 h-8 rounded-lg bg-[#3b82f6]/15 border border-[#3b82f6]/35 flex items-center justify-center">
                            <Shield className="w-4 h-4 text-[#3b82f6]" />
                        </div>
                        <span className="text-base font-semibold tracking-tight text-[#e6edf3]">
                            Cyber<span className="text-[#06b6d4]">Sentinel</span>
                        </span>
                    </button>

                    <nav className="flex items-center gap-1">
                        <button type="button" onClick={() => scrollTo(scannerRef, 'scanner')} className={navBtn('scanner')}>
                            Scanner
                        </button>
                        <button type="button" onClick={() => scrollTo(recentRef, 'recent')} className={navBtn('recent')}>
                            Recent{history.length > 0 ? ` (${history.length})` : ''}
                        </button>
                        <button type="button" onClick={() => scrollTo(overviewRef, 'overview')} className={navBtn('overview')}>
                            Overview
                        </button>
                    </nav>

                    {dbStatus && (
                        <div
                            className={`hidden md:flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-1 rounded-full border ${
                                dbStatus === 'connected'
                                    ? 'bg-[#22c55e]/10 border-[#22c55e]/25 text-[#22c55e]'
                                    : 'bg-[#11161d] border-[#1f2937] text-[#64748b]'
                            }`}
                        >
                            <Database className="w-3 h-3" />
                            {dbStatus === 'connected' ? 'DB Online' : 'DB Offline'}
                        </div>
                    )}
                </div>
            </header>

            <main className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-6 py-8 space-y-12">
                {/* ── Scanner (Above the fold) ── */}
                <section ref={scannerRef} className="scroll-mt-20 space-y-6">
                    <div>
                        <h1 className="text-2xl sm:text-[28px] font-semibold tracking-tight text-[#e6edf3]">
                            URL Threat Scanner
                        </h1>
                        <p className="text-sm text-[#94a3b8] mt-1">
                            Inspect suspicious links using lexical analysis, SSL verification, and domain metadata.
                        </p>
                    </div>

                    <form
                        onSubmit={handleAnalyze}
                        className="cs-panel rounded-xl p-2 flex flex-col sm:flex-row gap-2 focus-within:border-[#06b6d4]/70 transition-colors"
                    >
                        <div className="relative flex-1 flex items-center">
                            <Search className="w-4 h-4 text-[#64748b] absolute left-3.5 pointer-events-none" />
                            <input
                                type="text"
                                value={url}
                                onChange={(e) => {
                                    setUrl(e.target.value);
                                    setError(null);
                                }}
                                placeholder="Paste a URL to inspect (e.g., https://example.com)"
                                className="w-full bg-transparent text-sm text-[#e6edf3] placeholder-[#64748b] py-2.5 pl-10 pr-3 outline-none font-mono"
                                disabled={loading}
                                aria-label="URL to scan"
                            />
                        </div>
                        <button
                            type="submit"
                            disabled={loading || !url.trim()}
                            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold bg-[#3b82f6] text-white hover:bg-[#2563eb] disabled:bg-[#171e27] disabled:text-[#64748b] disabled:cursor-not-allowed transition-colors cursor-pointer shrink-0"
                        >
                            {loading ? (
                                <>
                                    <Loader2 className="w-4 h-4 animate-spin" />
                                    Analyzing...
                                </>
                            ) : (
                                'Analyze URL'
                            )}
                        </button>
                    </form>

                    {/* Loading State */}
                    {loading && (
                        <div className="cs-panel cs-enter rounded-xl p-5 space-y-3" role="status" aria-live="polite">
                            <div className="flex items-start gap-3">
                                <Loader2 className="w-4 h-4 text-[#06b6d4] animate-spin shrink-0 mt-0.5" />
                                <div>
                                    <p className="text-sm font-semibold text-[#e6edf3]">Analyzing URL...</p>
                                    <p className="text-xs text-[#94a3b8] mt-0.5">
                                        Checking lexical structure, SSL certificate validity, and WHOIS metadata.
                                    </p>
                                </div>
                            </div>
                            <div className="cs-scan-track">
                                <div className="cs-scan-indicator" />
                            </div>
                        </div>
                    )}

                    {/* Error State */}
                    {error && (
                        <div className="cs-enter rounded-xl border border-[#ef4444]/35 bg-[#ef4444]/10 p-4 flex items-start gap-3" role="alert">
                            <AlertTriangle className="w-5 h-5 text-[#ef4444] shrink-0 mt-0.5" />
                            <div>
                                <p className="text-sm font-semibold text-[#ef4444]">Scan Failed</p>
                                <p className="text-sm text-[#e6edf3] mt-0.5">{error}</p>
                                <p className="text-xs text-[#94a3b8] mt-1">
                                    Unable to verify safety. Do not assume this URL is safe.
                                </p>
                            </div>
                        </div>
                    )}

                    {/* Result Panel */}
                    {result && resultMeta && (
                        <div id="results" className="space-y-4">
                            <div className={`cs-panel cs-enter rounded-xl border-t-2 ${resultMeta.topBorder} p-5 sm:p-6 space-y-5`}>
                                {/* Verdict Header */}
                                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                                    <div className="flex items-center gap-3.5">
                                        <div className={`w-11 h-11 rounded-lg border flex items-center justify-center shrink-0 ${resultMeta.bg} ${resultMeta.border}`}>
                                            <ResultIcon className={`w-6 h-6 ${resultMeta.text}`} />
                                        </div>
                                        <div>
                                            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748b]">
                                                Assessment
                                            </p>
                                            <div className="flex items-center gap-2.5 mt-0.5">
                                                <h2 className={`text-2xl font-bold tracking-tight ${resultMeta.text}`}>
                                                    {result.risk_level || 'Unknown'}
                                                </h2>
                                                {result.is_shortener && (
                                                    <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-full bg-[#38bdf8]/10 border border-[#38bdf8]/30 text-[#38bdf8]">
                                                        <Link2 className="w-3 h-3" /> Shortened URL
                                                    </span>
                                                )}
                                            </div>
                                        </div>
                                    </div>

                                    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 sm:text-right">
                                        <div>
                                            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748b]">
                                                Risk Score
                                            </p>
                                            <AnimatedRiskScore
                                                score={result.risk_score}
                                                className={`text-2xl font-bold font-mono ${resultMeta.text}`}
                                            />
                                            {typeof result.model_score === 'number' &&
                                                typeof result.risk_score === 'number' &&
                                                Math.abs(result.model_score - result.risk_score) >= 0.01 && (
                                                    <p className="text-[11px] font-mono text-[#64748b]">
                                                        Model: {formatRiskScore(result.model_score)}
                                                    </p>
                                                )}
                                        </div>
                                        <div>
                                            <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748b] flex items-center sm:justify-end gap-1">
                                                <Lock className="w-3 h-3" /> Confidence
                                            </p>
                                            <p className="text-sm font-semibold text-[#e6edf3] capitalize mt-1">
                                                {result.confidence || 'N/A'}
                                            </p>
                                            {result.model_confidence && result.model_confidence !== result.confidence && (
                                                <p className="text-[11px] text-[#64748b] capitalize">
                                                    Model: {result.model_confidence}
                                                </p>
                                            )}
                                        </div>
                                    </div>
                                </div>

                                {/* Risk Progress Bar */}
                                <div className="w-full h-2 rounded-full bg-[#171e27] overflow-hidden">
                                    <div
                                        className={`h-full rounded-full cs-bar-fill ${resultMeta.bar}`}
                                        style={{ width: `${barReady ? scorePct : 0}%` }}
                                    />
                                </div>

                                {/* Optional assessment_note (gracefully skipped on older DB records) */}
                                {result.assessment_note && (
                                    <div
                                        className={`rounded-lg border p-3.5 flex items-start gap-2.5 text-sm ${
                                            resultMeta.label === 'Suspicious'
                                                ? 'bg-[#f59e0b]/10 border-[#f59e0b]/30 text-[#e6edf3]'
                                                : 'bg-[#38bdf8]/10 border-[#38bdf8]/30 text-[#e6edf3]'
                                        }`}
                                    >
                                        <Info
                                            className={`w-4 h-4 shrink-0 mt-0.5 ${
                                                resultMeta.label === 'Suspicious' ? 'text-[#f59e0b]' : 'text-[#38bdf8]'
                                            }`}
                                        />
                                        <p className="leading-relaxed">{result.assessment_note}</p>
                                    </div>
                                )}

                                {/* Scanned URL well (Visit button intentionally removed) */}
                                <div>
                                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748b] mb-1.5">
                                        Scanned URL
                                    </p>
                                    <div className="cs-panel-elevated rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-3">
                                        <span className="text-xs sm:text-sm font-mono text-[#e6edf3] break-all">
                                            {result.url}
                                        </span>
                                        <button
                                            type="button"
                                            onClick={() => handleCopyUrl(result.url)}
                                            className="shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium text-[#94a3b8] hover:text-[#e6edf3] bg-[#11161d] border border-[#1f2937] hover:border-[#2d3b4e] transition-colors cursor-pointer"
                                        >
                                            {copied ? <Check className="w-3.5 h-3.5 text-[#22c55e]" /> : <Copy className="w-3.5 h-3.5" />}
                                            {copied ? 'Copied' : 'Copy'}
                                        </button>
                                    </div>
                                </div>

                                <p className="text-xs text-[#64748b] pt-2 border-t border-[#1f2937]">
                                    Disclaimer: Automated predictions are not a guarantee that a URL is safe. Do not open or enter sensitive information on suspicious or inconclusive links.
                                </p>
                            </div>

                            {/* Diagnostics Grid */}
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                <div className="cs-panel rounded-xl p-5 space-y-3">
                                    <h3 className="text-sm font-semibold text-[#e6edf3]">SSL &amp; Connection</h3>
                                    <SSLCard ssl={result.ssl_info} />
                                    {result.features && (
                                        <div className="grid grid-cols-2 gap-2.5 pt-1">
                                            <div className="cs-panel-elevated rounded-lg px-3 py-2">
                                                <p className="text-[11px] text-[#64748b]">Protocol</p>
                                                <p className="text-xs font-mono font-semibold text-[#e6edf3] mt-0.5">
                                                    {result.features.https_token === 1 ? 'HTTPS' : 'HTTP'}
                                                </p>
                                            </div>
                                            <div className="cs-panel-elevated rounded-lg px-3 py-2">
                                                <p className="text-[11px] text-[#64748b]">URL Length</p>
                                                <p className="text-xs font-mono font-semibold text-[#e6edf3] mt-0.5">
                                                    {result.features.url_length ?? 'N/A'} chars
                                                </p>
                                            </div>
                                            <div className="cs-panel-elevated rounded-lg px-3 py-2">
                                                <p className="text-[11px] text-[#64748b]">Subdomains</p>
                                                <p className="text-xs font-mono font-semibold text-[#e6edf3] mt-0.5">
                                                    {result.features.qty_subdomain ?? 0}
                                                </p>
                                            </div>
                                            <div className="cs-panel-elevated rounded-lg px-3 py-2">
                                                <p className="text-[11px] text-[#64748b]">Suspicious Terms</p>
                                                <p className="text-xs font-mono font-semibold text-[#e6edf3] mt-0.5">
                                                    {result.features.suspicious_words ?? 0}
                                                </p>
                                            </div>
                                        </div>
                                    )}
                                </div>

                                <div className="cs-panel rounded-xl p-5 space-y-3">
                                    <h3 className="text-sm font-semibold text-[#e6edf3]">Detection Flags</h3>
                                    {result.feature_flags?.length > 0 ? (
                                        <ul className="space-y-2">
                                            {result.feature_flags.map((flag, i) => (
                                                <li
                                                    key={i}
                                                    className="cs-panel-elevated rounded-lg border-l-2 border-l-[#f59e0b] px-3.5 py-2.5 text-xs text-[#e6edf3] leading-relaxed"
                                                >
                                                    {flag}
                                                </li>
                                            ))}
                                        </ul>
                                    ) : (
                                        <div className="cs-panel-elevated rounded-lg p-4 text-xs text-[#94a3b8]">
                                            No suspicious URL characteristics were flagged.
                                        </div>
                                    )}
                                </div>
                            </div>

                            {result.shap_values && <FeatureChart shapValues={result.shap_values} />}
                        </div>
                    )}
                </section>

                {/* ── Recent Scans ── */}
                <section ref={recentRef} className="scroll-mt-20 space-y-4">
                    <div className="flex items-center justify-between gap-3">
                        <div>
                            <h2 className="text-lg font-semibold text-[#e6edf3] flex items-center gap-2">
                                <Activity className="w-4 h-4 text-[#06b6d4]" /> Recent Scans
                            </h2>
                            <p className="text-xs text-[#94a3b8] mt-0.5">
                                {dbStatus === 'connected'
                                    ? 'Loaded from MongoDB scan history.'
                                    : 'In-session history (MongoDB offline).'}
                            </p>
                        </div>
                        {history.length > 0 && (
                            <button
                                type="button"
                                onClick={() => {
                                    setHistory([]);
                                    setResult(null);
                                }}
                                className="text-xs font-medium text-[#94a3b8] hover:text-[#ef4444] px-3 py-1.5 rounded-md border border-[#1f2937] hover:border-[#ef4444]/35 transition-colors cursor-pointer"
                            >
                                Clear Feed
                            </button>
                        )}
                    </div>

                    {history.length === 0 ? (
                        <div className="cs-panel rounded-xl p-10 text-center">
                            <p className="text-sm text-[#94a3b8]">No scans yet.</p>
                            <p className="text-xs text-[#64748b] mt-1">
                                Submit a URL above to inspect it and record it here.
                            </p>
                        </div>
                    ) : (
                        <div className="cs-panel rounded-xl overflow-hidden">
                            {history.map((item, i) => (
                                <RecentScanRow
                                    key={i}
                                    item={item}
                                    onSelect={() => {
                                        setResult(item.result);
                                        setUrl(item.url);
                                        setError(null);
                                        scrollTo(scannerRef, 'scanner');
                                    }}
                                />
                            ))}
                        </div>
                    )}
                </section>

                {/* ── Overview ── */}
                <section ref={overviewRef} className="scroll-mt-20 space-y-4">
                    <div>
                        <h2 className="text-lg font-semibold text-[#e6edf3]">Overview</h2>
                        <p className="text-xs text-[#94a3b8] mt-0.5">
                            Summary counts and distribution across all recorded scans.
                        </p>
                    </div>
                    <OverviewSection history={history} />
                </section>
            </main>

            <footer className="border-t border-[#1f2937] py-6 text-center">
                <p className="text-xs text-[#64748b]">
                    CyberSentinel · URL Phishing Detection Console
                </p>
            </footer>
        </div>
    );
}

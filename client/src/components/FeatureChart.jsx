import {
    BarChart,
    Bar,
    XAxis,
    YAxis,
    Tooltip,
    ResponsiveContainer,
    Cell,
    ReferenceLine,
} from 'recharts';

const FEATURE_LABELS = {
    url_length: 'URL Length',
    qty_dot_url: 'Dot Count',
    qty_at_url: '@ Symbol',
    qty_hyphen_url: 'Hyphen Count',
    https_token: 'HTTPS',
    ip_present: 'IP Address',
    qty_subdomain: 'Subdomains',
    suspicious_words: 'Suspicious Keywords',
    domain_age_days: 'Domain Age (days)',
    registration_length_days: 'Registration Length',
};

const CustomTooltip = ({ active, payload }) => {
    if (active && payload && payload.length) {
        const v = payload[0].value;
        return (
            <div className="bg-[#171e27] border border-[#2d3b4e] rounded-lg px-3 py-2 text-xs shadow-lg">
                <p className="text-[#e6edf3] font-semibold">{payload[0].payload.label}</p>
                <p className={`font-mono mt-0.5 ${v >= 0 ? 'text-[#ef4444]' : 'text-[#22c55e]'}`}>
                    SHAP: {v > 0 ? '+' : ''}{v.toFixed(4)}
                </p>
                <p className="text-[#94a3b8] mt-0.5">
                    {v >= 0 ? 'Pushes toward phishing' : 'Pushes toward legitimate'}
                </p>
            </div>
        );
    }
    return null;
};

export default function FeatureChart({ shapValues }) {
    if (!shapValues || Object.keys(shapValues).length === 0) return null;

    const prefersReducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const data = Object.entries(shapValues)
        .map(([key, value]) => ({
            key,
            label: FEATURE_LABELS[key] || key,
            value: parseFloat(Number(value).toFixed(4)),
            absValue: Math.abs(Number(value)),
        }))
        .sort((a, b) => b.absValue - a.absValue);

    return (
        <section className="cs-panel cs-enter-delay rounded-xl p-5 sm:p-6 w-full">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-5">
                <div>
                    <h3 className="text-base font-semibold text-[#e6edf3]">
                        Model Feature Contributions (SHAP)
                    </h3>
                    <p className="text-xs text-[#94a3b8] mt-0.5">
                        Relative contribution of each lexical feature to the raw model score.
                    </p>
                </div>
                <div className="flex items-center gap-4 text-xs text-[#94a3b8] shrink-0">
                    <span className="flex items-center gap-1.5">
                        <span className="inline-block w-2.5 h-2.5 rounded-sm bg-[#ef4444]" />
                        Phishing signal
                    </span>
                    <span className="flex items-center gap-1.5">
                        <span className="inline-block w-2.5 h-2.5 rounded-sm bg-[#22c55e]" />
                        Legitimate signal
                    </span>
                </div>
            </div>

            <div className="w-full overflow-x-auto">
                <div className="min-w-[300px]">
                    <ResponsiveContainer width="100%" height={data.length * 38 + 24}>
                        <BarChart
                            data={data}
                            layout="vertical"
                            margin={{ top: 0, right: 20, left: 4, bottom: 0 }}
                        >
                            <XAxis
                                type="number"
                                tick={{ fill: '#64748b', fontSize: 11 }}
                                axisLine={{ stroke: '#1f2937' }}
                                tickLine={false}
                                tickFormatter={(v) => (v > 0 ? `+${v.toFixed(2)}` : v.toFixed(2))}
                            />
                            <YAxis
                                type="category"
                                dataKey="label"
                                width={120}
                                tick={{ fill: '#94a3b8', fontSize: 11 }}
                                axisLine={false}
                                tickLine={false}
                            />
                            <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(255,255,255,0.03)' }} />
                            <ReferenceLine x={0} stroke="#2d3b4e" strokeDasharray="3 3" />
                            <Bar
                                dataKey="value"
                                radius={[0, 4, 4, 0]}
                                maxBarSize={18}
                                isAnimationActive={!prefersReducedMotion}
                                animationDuration={420}
                            >
                                {data.map((entry, i) => (
                                    <Cell key={i} fill={entry.value >= 0 ? '#ef4444' : '#22c55e'} />
                                ))}
                            </Bar>
                        </BarChart>
                    </ResponsiveContainer>
                </div>
            </div>
        </section>
    );
}

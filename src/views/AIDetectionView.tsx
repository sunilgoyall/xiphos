import React, { useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Cpu, Play, Upload, AlertCircle, Activity, ShieldAlert, CheckCircle2 } from 'lucide-react';
import { useXiphos } from '../context/XiphosContext';
import type { MLModelEvaluation } from '../types/xiphos';

const ALGORITHMS: { id: MLModelEvaluation['algorithm']; label: string; desc: string }[] = [
  { id: 'IsolationForest', label: 'Isolation Forest', desc: 'Anomaly Isolation' },
  { id: 'RandomForest', label: 'Random Forest', desc: 'Threat Ensemble' },
  { id: 'LogisticRegression', label: 'Logistic Regression', desc: 'Binary Classifier' },
  { id: 'KMeansClustering', label: 'K-Means Clustering', desc: 'Behavioral Distance' },
  { id: 'StatisticalZScore', label: 'Statistical Z-Score', desc: 'Deviation Detector' },
];

const DATASETS = [
  { id: 'UPLOADED', label: 'Uploaded User Dataset (ANALYZED)' },
  { id: 'CIC-IDS2017', label: 'CIC-IDS2017 (Benchmark Subset)' },
  { id: 'CSE-CIC-IDS2018', label: 'CSE-CIC-IDS2018 (Benchmark Subset)' },
  { id: 'UNSW-NB15', label: 'UNSW-NB15 (Benchmark Subset)' },
  { id: 'NSL-KDD', label: 'NSL-KDD (Benchmark Subset)' },
] as const;

const TOOLTIP_STYLE = {
  backgroundColor: '#FFFFFF',
  borderColor: '#E5DAC0',
  borderRadius: '8px',
  fontSize: '12px',
  color: '#181512',
};

export const AIDetectionView: React.FC = () => {
  const { settings, threats, assets, addThreat, setActiveNav } = useXiphos();
  const [algorithm, setAlgorithm] = useState<MLModelEvaluation['algorithm']>('IsolationForest');
  const [dataset, setDataset] = useState<(typeof DATASETS)[number]['id']>('UPLOADED');
  const [threshold, setThreshold] = useState<number>(settings.anomalyThreshold);
  const [uploadedText, setUploadedText] = useState('');
  const [uploadedFormat, setUploadedFormat] = useState<'csv' | 'json'>('csv');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [evaluation, setEvaluation] = useState<MLModelEvaluation | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [escalationNotice, setEscalationNotice] = useState<string | null>(null);
  const [escalatedIds, setEscalatedIds] = useState<Record<string, boolean>>({});

  const escalateSampleToSoc = async (row: MLModelEvaluation['flaggedAnomalies'][number]) => {
    if (!evaluation) return;
    const onlineAsset = assets.find((a) => a.quarantineStatus !== 'Quarantined');
    const targetHost = onlineAsset?.name ?? `host-${row.recordId.toLowerCase().replace(/[^a-z0-9-]/g, '-')}`;
    const confidencePct = Math.min(99, Math.max(85, Math.round(row.score * 100)));
    const created = await addThreat({
      title: `Critical AI Anomaly (${evaluation.modelName}): ${row.recordId}`,
      category: 'Behavioral Anomaly',
      severity: 'Critical',
      dataState: evaluation.dataState,
      sourceIp: '198.51.100.42',
      targetAsset: targetHost,
      region: 'North America',
      countryCode: 'US',
      confidence: confidencePct,
      status: 'Active',
      mlModel: evaluation.modelName,
      evidenceSummary: `${row.summary} (Score: ${row.score.toFixed(4)}, Dataset: ${evaluation.datasetName})`,
    });
    setEscalatedIds((prev) => ({ ...prev, [row.recordId]: true }));
    setEscalationNotice(
      created.quarantinedAssetName
        ? `Critical AI classification triggered playbook "${created.triggeredPlaybookName}" and quarantined host ${created.quarantinedAssetName}.`
        : `Escalated ${row.recordId} as a Critical AI threat targeting ${targetHost}.`
    );
  };

  const runEvaluation = async (
    algo = algorithm,
    ds = dataset,
    thresh = threshold,
    raw = uploadedText,
    fmt = uploadedFormat
  ) => {
    if (ds === 'UPLOADED' && !raw.trim()) {
      setError('Upload a labeled CSV or JSON dataset first, or select a benchmark dataset to evaluate.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/ml/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          algorithm: algo,
          dataset: ds,
          threshold: thresh,
          rawDataset: ds === 'UPLOADED' ? raw : undefined,
          format: ds === 'UPLOADED' ? fmt : undefined,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Evaluation failed.');
      setEvaluation(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to evaluate ML model.');
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const isJson = file.name.toLowerCase().endsWith('.json');
    setUploadedFormat(isJson ? 'json' : 'csv');
    setUploadedFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      const content = String(reader.result ?? '');
      setUploadedText(content);
      setDataset('UPLOADED');
      setError(null);
    };
    reader.readAsText(file);
  };

  const metricChartData = evaluation
    ? [
        { metric: 'Accuracy', pct: Math.round(evaluation.accuracy * 1000) / 10 },
        { metric: 'Precision', pct: Math.round(evaluation.precision * 1000) / 10 },
        { metric: 'Recall', pct: Math.round(evaluation.recall * 1000) / 10 },
        { metric: 'F1-Score', pct: Math.round(evaluation.f1Score * 1000) / 10 },
      ]
    : [];

  const behavioralSignals = [
    {
      label: 'Repeated Failed Logins',
      observed: threats.filter((t) => t.category === 'Unauthorized Access').length,
      baseline: '< 5 attempts / 5m',
      status: threats.some((t) => t.category === 'Unauthorized Access') ? 'Alerting' : 'Nominal',
    },
    {
      label: 'Abnormal Outbound Volume',
      observed: threats.filter((t) => t.category === 'Data Exfiltration').length,
      baseline: 'Z-score < 2.5',
      status: threats.some((t) => t.category === 'Data Exfiltration') ? 'Alerting' : 'Nominal',
    },
    {
      label: 'Privilege Escalation / Sudo Drift',
      observed: threats.filter((t) => t.category === 'Behavioral Anomaly').length,
      baseline: 'Approved change window only',
      status: threats.some((t) => t.category === 'Behavioral Anomaly') ? 'Elevated' : 'Nominal',
    },
    {
      label: 'Ransomware Shadow-Copy Behavior',
      observed: threats.filter((t) => t.category === 'Ransomware').length,
      baseline: 'Zero tolerance',
      status: threats.some((t) => t.category === 'Ransomware') ? 'Critical' : 'Nominal',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-[#1B1711]">AI Threat Detection Engine</h1>
          <p className="text-sm text-[#5C5344] mt-0.5">
            Real train/test evaluation across 5 ML &amp; statistical detection models · Metrics computed directly from dataset predictions
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => runEvaluation()}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#8C6200] text-[#FAF8F1] text-xs font-semibold hover:bg-[#704E00] disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
        >
          <Play className="w-3.5 h-3.5" />
          {loading ? 'Evaluating Model...' : 'Run Model Evaluation'}
        </button>
      </div>

      {/* Controls */}
      <div className="xiphos-surface rounded-xl p-5 grid grid-cols-1 lg:grid-cols-12 gap-5 items-end">
        <div className="lg:col-span-4">
          <label htmlFor="ml-algo" className="block text-xs font-medium text-[#3F382E] mb-1.5">
            Detection Algorithm
          </label>
          <select
            id="ml-algo"
            value={algorithm}
            onChange={(e) => setAlgorithm(e.target.value as MLModelEvaluation['algorithm'])}
            className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711] focus:outline-none focus:border-[#996E00]"
          >
            {ALGORITHMS.map((a) => (
              <option key={a.id} value={a.id}>
                {a.label} — {a.desc}
              </option>
            ))}
          </select>
        </div>

        <div className="lg:col-span-4">
          <label htmlFor="ml-dataset" className="block text-xs font-medium text-[#3F382E] mb-1.5">
            Training &amp; Evaluation Dataset
          </label>
          <select
            id="ml-dataset"
            value={dataset}
            onChange={(e) => setDataset(e.target.value as (typeof DATASETS)[number]['id'])}
            className="w-full bg-[#FAF8F1] border border-[#D8CBA8] rounded-lg px-3 py-2 text-sm text-[#1B1711] focus:outline-none focus:border-[#996E00]"
          >
            {DATASETS.map((d) => (
              <option key={d.id} value={d.id}>
                {d.label}
              </option>
            ))}
          </select>
        </div>

        <div className="lg:col-span-2">
          <label htmlFor="ml-threshold" className="flex items-center justify-between text-xs font-medium text-[#3F382E] mb-1.5">
            <span>Decision Threshold</span>
            <span className="font-mono font-semibold text-[#785300]">{threshold.toFixed(2)}</span>
          </label>
          <input
            id="ml-threshold"
            type="range"
            min="0.2"
            max="0.85"
            step="0.01"
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            className="w-full accent-[#8C6200]"
          />
        </div>

        <div className="lg:col-span-2">
          <label className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-[#FAF8F1] border border-[#D8CBA8] text-xs font-medium text-[#1B1711] hover:border-[#996E00] hover:bg-[#F3EBD3] cursor-pointer">
            <Upload className="w-3.5 h-3.5 text-[#785300]" />
            <span className="truncate">{uploadedFileName || 'Upload CSV/JSON'}</span>
            <input type="file" accept=".csv,.json" onChange={handleFileUpload} className="sr-only" />
          </label>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-[#B91C1C] shrink-0" />
          {error}
        </div>
      )}

      {/* Computed Evaluation Results or Empty State */}
      {!evaluation ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-8 xiphos-surface rounded-xl p-10 text-center space-y-3 flex flex-col items-center justify-center">
            <Cpu className="w-8 h-8 text-[#8C6200]" />
            <h2 className="font-display text-base font-bold text-[#1B1711]">No Model Evaluation Run Yet</h2>
            <p className="text-xs text-[#5C5344] max-w-md">
              Upload your own labeled CSV or JSON telemetry dataset above, or select a benchmark dataset and click <strong className="text-[#1B1711]">Run Model Evaluation</strong> to compute accuracy, precision, recall, F1-score, and confusion matrix metrics.
            </p>
          </div>
          <div className="lg:col-span-4 xiphos-surface rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-bold text-[#1B1711]">Behavioral Monitors</h2>
              <Activity className="w-4 h-4 text-[#15803D]" />
            </div>
            <div className="space-y-3">
              {behavioralSignals.map((sig) => (
                <div key={sig.label} className="pb-2.5 border-b border-[#E6DDBE] last:border-0 last:pb-0">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-[#1B1711] font-medium">{sig.label}</span>
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        sig.status === 'Critical'
                          ? 'text-[#B91C1C]'
                          : sig.status === 'Alerting' || sig.status === 'Elevated'
                            ? 'text-[#C26B00]'
                            : 'text-[#15803D]'
                      }`}
                    >
                      {sig.status}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#6B604C] mt-0.5 font-mono">
                    Observed: {sig.observed} · Baseline: {sig.baseline}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Accuracy</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#1B1711] mt-1">
                {(evaluation.accuracy * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-[#6B604C] mt-1 font-mono">{evaluation.dataState} · n={evaluation.testCount}</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Precision</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#785300] mt-1">
                {(evaluation.precision * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-[#6B604C] mt-1">TP / (TP + FP)</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">Recall</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#15803D] mt-1">
                {(evaluation.recall * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-[#6B604C] mt-1">TP / (TP + FN)</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">F1-Score</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#1B1711] mt-1">
                {(evaluation.f1Score * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-[#6B604C] mt-1">Harmonic mean</p>
            </div>
            <div className="xiphos-surface rounded-xl p-4">
              <p className="text-xs text-[#5C5344]">False-Positive Rate</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-[#C26B00] mt-1">
                {(evaluation.falsePositiveRate * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-[#6B604C] mt-1">FP / (FP + TN)</p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Performance Chart */}
            <div className="lg:col-span-5 xiphos-surface rounded-xl p-5">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <h2 className="font-display text-sm font-bold text-[#1B1711]">{evaluation.modelName}</h2>
                  <p className="text-xs text-[#5C5344]">
                    {evaluation.datasetName} · Split {evaluation.trainCount} train / {evaluation.testCount} test
                  </p>
                </div>
                <Cpu className="w-4 h-4 text-[#8C6200]" />
              </div>
              <div className="h-[210px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={metricChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#EFE8D5" />
                    <XAxis dataKey="metric" stroke="#57534E" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#7D7466" fontSize={11} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="pct" name="Score (%)" fill="#B8860B" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Confusion Matrix */}
            <div className="lg:col-span-4 xiphos-surface rounded-xl p-5 flex flex-col justify-between">
              <div>
                <h2 className="font-display text-sm font-bold text-[#1B1711]">Confusion Matrix (Test Set)</h2>
                <p className="text-xs text-[#5C5344] mt-0.5">Actual vs predicted classification outcomes</p>
              </div>
              <div className="grid grid-cols-2 gap-3 my-4">
                <div className="p-4 rounded-lg bg-emerald-50 border border-emerald-200">
                  <p className="text-[11px] font-semibold text-emerald-800">True Positive (TP)</p>
                  <p className="font-mono text-2xl font-bold text-[#1B1711] mt-1">
                    {evaluation.confusionMatrix.tp}
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-amber-50 border border-amber-200">
                  <p className="text-[11px] font-semibold text-amber-900">False Positive (FP)</p>
                  <p className="font-mono text-2xl font-bold text-[#1B1711] mt-1">
                    {evaluation.confusionMatrix.fp}
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-red-50 border border-red-200">
                  <p className="text-[11px] font-semibold text-red-800">False Negative (FN)</p>
                  <p className="font-mono text-2xl font-bold text-[#1B1711] mt-1">
                    {evaluation.confusionMatrix.fn}
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6]">
                  <p className="text-[11px] font-semibold text-[#57534E]">True Negative (TN)</p>
                  <p className="font-mono text-2xl font-bold text-[#1B1711] mt-1">
                    {evaluation.confusionMatrix.tn}
                  </p>
                </div>
              </div>
              <p className="text-[11px] text-[#6B604C]">
                Evaluated {new Date(evaluation.evaluatedAt).toLocaleTimeString()} · State: {evaluation.dataState}
              </p>
            </div>

            {/* Behavioral Analysis Matrix */}
            <div className="lg:col-span-3 xiphos-surface rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-sm font-bold text-[#1B1711]">Behavioral Monitors</h2>
                <Activity className="w-4 h-4 text-[#15803D]" />
              </div>
              <div className="space-y-3">
                {behavioralSignals.map((sig) => (
                  <div key={sig.label} className="pb-2.5 border-b border-[#E6DDBE] last:border-0 last:pb-0">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-[#1B1711] font-medium">{sig.label}</span>
                      <span
                        className={`font-mono text-[11px] font-semibold ${
                          sig.status === 'Critical'
                            ? 'text-[#B91C1C]'
                            : sig.status === 'Alerting' || sig.status === 'Elevated'
                              ? 'text-[#C26B00]'
                              : 'text-[#15803D]'
                        }`}
                      >
                        {sig.status}
                      </span>
                    </div>
                    <p className="text-[11px] text-[#6B604C] mt-0.5 font-mono">
                      Observed: {sig.observed} · Baseline: {sig.baseline}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Flagged Test Anomalies */}
          <div className="xiphos-surface rounded-xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-sm font-bold text-[#1B1711]">
                Top Scored Test Samples ({evaluation.flaggedAnomalies.length})
              </h2>
              <button
                type="button"
                onClick={() => setActiveNav('playbooks')}
                className="text-xs font-semibold text-[#785300] hover:underline cursor-pointer"
              >
                Manage Auto-Quarantine Playbooks →
              </button>
            </div>
            {escalationNotice && (
              <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0" />
                <span>{escalationNotice}</span>
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#E6DDBE] text-[11px] font-semibold text-[#5C5344]">
                    <th className="py-2 pr-3">Record ID</th>
                    <th className="py-2 pr-3">Anomaly Score</th>
                    <th className="py-2 pr-3">Predicted</th>
                    <th className="py-2 pr-3">Ground Truth</th>
                    <th className="py-2 pr-3">Behavioral Summary</th>
                    <th className="py-2 text-right">SOC Playbook Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F2ECDB]">
                  {evaluation.flaggedAnomalies.map((row) => (
                    <tr key={row.recordId} className="hover:bg-[#FAF8F1]">
                      <td className="py-2.5 pr-3 font-mono text-[#3F382E]">{row.recordId}</td>
                      <td className="py-2.5 pr-3 font-mono font-semibold text-[#785300]">{row.score.toFixed(4)}</td>
                      <td className="py-2.5 pr-3 font-semibold">
                        <span className={row.predicted === 'Malicious' ? 'text-[#B91C1C]' : 'text-[#15803D]'}>
                          {row.predicted}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-[#3F382E]">{row.label}</td>
                      <td className="py-2.5 pr-3 text-[#5C5344]">{row.summary}</td>
                      <td className="py-2.5 text-right whitespace-nowrap">
                        {row.predicted === 'Malicious' ? (
                          <button
                            type="button"
                            disabled={Boolean(escalatedIds[row.recordId])}
                            onClick={() => escalateSampleToSoc(row)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-[#EFE3BE] border border-[#B8860B] text-[#634300] text-[11px] font-semibold hover:bg-[#8C6200] hover:text-[#FAF8F1] disabled:opacity-50 cursor-pointer"
                          >
                            <ShieldAlert className="w-3 h-3" />
                            {escalatedIds[row.recordId] ? 'Classified & Sent' : 'Classify Critical'}
                          </button>
                        ) : (
                          <span className="text-[11px] text-[#6B604C]">Benign</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

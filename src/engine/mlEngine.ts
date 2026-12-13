import type {
  AuthorizedAsset,
  HealthScoreBreakdown,
  MLModelEvaluation,
  SecurityIncident,
  ThreatEvent,
  VulnerabilityRecord,
} from '../types/xiphos.ts';

export interface FeatureRecord {
  id: string;
  features: number[]; // [packetsPerSec, bytesPerSec, failedLogins, portEntropy, durationSec, payloadEntropy]
  label: 0 | 1; // 0 = benign, 1 = malicious/anomalous
  summary: string;
}

export const FEATURE_NAMES = [
  'Packets/sec',
  'Bytes/sec',
  'Failed Logins',
  'Port Entropy',
  'Flow Duration (s)',
  'Payload Entropy',
] as const;

// Deterministic PRNG (Mulberry32) so evaluations are reproducible and auditable
function createRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Generates realistic, deterministic benchmark feature subsets modeled after
 * standard intrusion detection datasets (CIC-IDS2017, UNSW-NB15, NSL-KDD).
 * Always clearly labeled as DEMO benchmark subsets when used without uploaded user data.
 */
export function generateBenchmarkDataset(
  dataset: 'CIC-IDS2017' | 'CSE-CIC-IDS2018' | 'UNSW-NB15' | 'NSL-KDD',
  size = 180
): FeatureRecord[] {
  const seedMap = {
    'CIC-IDS2017': 201701,
    'CSE-CIC-IDS2018': 201802,
    'UNSW-NB15': 201503,
    'NSL-KDD': 200904,
  };
  const rand = createRng(seedMap[dataset]);
  const records: FeatureRecord[] = [];
  const attackProfiles = [
    'SYN flood burst with elevated packet rate',
    'SSH credential brute-force sequence',
    'High-entropy encrypted C2 beaconing payload',
    'Horizontal lateral port sweep across subnet',
    'Anomalous outbound DNS/HTTPS exfiltration burst',
  ];

  for (let i = 0; i < size; i++) {
    // ~24% malicious class balance
    const isAttack = rand() < 0.24;
    if (!isAttack) {
      const pps = 8 + rand() * 55;
      const bps = 1200 + rand() * 14000;
      const failedLogins = rand() < 0.9 ? 0 : Math.floor(rand() * 2);
      const portEntropy = 0.4 + rand() * 1.4;
      const duration = 0.2 + rand() * 12;
      const payloadEntropy = 2.8 + rand() * 2.5;
      records.push({
        id: `${dataset}-REC-${String(i + 1).padStart(4, '0')}`,
        features: [pps, bps, failedLogins, portEntropy, duration, payloadEntropy],
        label: 0,
        summary: 'Baseline authenticated network session',
      });
    } else {
      const profileIdx = i % attackProfiles.length;
      const subtle = rand() < 0.12; // realistic overlap/hard cases so metrics aren't 100% artificial
      const pps = subtle ? 52 + rand() * 35 : 140 + rand() * 680;
      const bps = subtle ? 13000 + rand() * 8000 : 38000 + rand() * 180000;
      const failedLogins = profileIdx === 1 ? 8 + Math.floor(rand() * 32) : Math.floor(rand() * 4);
      const portEntropy = profileIdx === 3 ? 4.2 + rand() * 2.8 : 2.1 + rand() * 2.5;
      const duration = profileIdx === 2 ? 45 + rand() * 220 : 0.05 + rand() * 4;
      const payloadEntropy = profileIdx === 2 || profileIdx === 4 ? 6.9 + rand() * 1.0 : 4.8 + rand() * 2.4;
      records.push({
        id: `${dataset}-REC-${String(i + 1).padStart(4, '0')}`,
        features: [pps, bps, failedLogins, portEntropy, duration, payloadEntropy],
        label: 1,
        summary: attackProfiles[profileIdx],
      });
    }
  }
  return records;
}

// Z-score feature standardization
function standardize(records: FeatureRecord[]): { normalized: number[][]; means: number[]; stds: number[] } {
  const dim = records[0]?.features.length ?? 0;
  const n = records.length || 1;
  const means = new Array<number>(dim).fill(0);
  const stds = new Array<number>(dim).fill(1);

  for (const r of records) {
    for (let j = 0; j < dim; j++) means[j] += r.features[j];
  }
  for (let j = 0; j < dim; j++) means[j] /= n;

  for (let j = 0; j < dim; j++) {
    let variance = 0;
    for (const r of records) {
      const diff = r.features[j] - means[j];
      variance += diff * diff;
    }
    stds[j] = Math.sqrt(variance / n) || 1;
  }

  const normalized = records.map((r) => r.features.map((v, j) => (v - means[j]) / stds[j]));
  return { normalized, means, stds };
}

function applyStandardize(records: FeatureRecord[], means: number[], stds: number[]): number[][] {
  return records.map((r) => r.features.map((v, j) => (v - means[j]) / (stds[j] || 1)));
}

// ---------------- ISOLATION FOREST ----------------
interface IsoNode {
  splitFeature?: number;
  splitValue?: number;
  left?: IsoNode;
  right?: IsoNode;
  size: number;
}

function harmonicC(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

function buildIsoTree(samples: number[][], height: number, maxHeight: number, rand: () => number): IsoNode {
  if (height >= maxHeight || samples.length <= 1) {
    return { size: samples.length };
  }
  const dim = samples[0].length;
  const splitFeature = Math.floor(rand() * dim);
  let minVal = Infinity;
  let maxVal = -Infinity;
  for (const row of samples) {
    if (row[splitFeature] < minVal) minVal = row[splitFeature];
    if (row[splitFeature] > maxVal) maxVal = row[splitFeature];
  }
  if (minVal === maxVal) {
    return { size: samples.length };
  }
  const splitValue = minVal + rand() * (maxVal - minVal);
  const leftRows: number[][] = [];
  const rightRows: number[][] = [];
  for (const row of samples) {
    if (row[splitFeature] < splitValue) leftRows.push(row);
    else rightRows.push(row);
  }
  return {
    splitFeature,
    splitValue,
    left: buildIsoTree(leftRows, height + 1, maxHeight, rand),
    right: buildIsoTree(rightRows, height + 1, maxHeight, rand),
    size: samples.length,
  };
}

function pathLength(point: number[], node: IsoNode, currentHeight: number): number {
  if (node.splitFeature === undefined || node.splitValue === undefined || !node.left || !node.right) {
    return currentHeight + harmonicC(node.size);
  }
  if (point[node.splitFeature] < node.splitValue) {
    return pathLength(point, node.left, currentHeight + 1);
  }
  return pathLength(point, node.right, currentHeight + 1);
}

function runIsolationForest(trainX: number[][], testX: number[][], threshold = 0.56): number[] {
  const rand = createRng(4242);
  const numTrees = 48;
  const subSampleSize = Math.min(64, trainX.length);
  const maxHeight = Math.ceil(Math.log2(Math.max(subSampleSize, 2)));
  const trees: IsoNode[] = [];

  for (let t = 0; t < numTrees; t++) {
    const sample: number[][] = [];
    for (let i = 0; i < subSampleSize; i++) {
      sample.push(trainX[Math.floor(rand() * trainX.length)]);
    }
    trees.push(buildIsoTree(sample, 0, maxHeight, rand));
  }

  const cNorm = harmonicC(subSampleSize) || 1;
  return testX.map((pt) => {
    let avgPath = 0;
    for (const tree of trees) {
      avgPath += pathLength(pt, tree, 0);
    }
    avgPath /= trees.length;
    const score = Math.pow(2, -avgPath / cNorm);
    return Number(score.toFixed(4));
  });
}

// ---------------- LOGISTIC REGRESSION ----------------
function sigmoid(z: number): number {
  const clamped = Math.max(-30, Math.min(30, z));
  return 1 / (1 + Math.exp(-clamped));
}

function runLogisticRegression(trainX: number[][], trainY: number[], testX: number[][]): number[] {
  const dim = trainX[0]?.length ?? 0;
  const weights = new Array<number>(dim).fill(0);
  let bias = 0;
  const lr = 0.15;
  const l2 = 0.01;
  const epochs = 180;
  const n = trainX.length || 1;

  for (let e = 0; e < epochs; e++) {
    const gradW = new Array<number>(dim).fill(0);
    let gradB = 0;
    for (let i = 0; i < n; i++) {
      let z = bias;
      for (let j = 0; j < dim; j++) z += weights[j] * trainX[i][j];
      const pred = sigmoid(z);
      const err = pred - trainY[i];
      gradB += err;
      for (let j = 0; j < dim; j++) gradW[j] += err * trainX[i][j];
    }
    bias -= (lr * gradB) / n;
    for (let j = 0; j < dim; j++) {
      weights[j] -= lr * (gradW[j] / n + l2 * weights[j]);
    }
  }

  return testX.map((row) => {
    let z = bias;
    for (let j = 0; j < dim; j++) z += weights[j] * row[j];
    return Number(sigmoid(z).toFixed(4));
  });
}

// ---------------- RANDOM FOREST (Gini Decision Trees) ----------------
interface DecisionNode {
  feature?: number;
  threshold?: number;
  left?: DecisionNode;
  right?: DecisionNode;
  prob?: number;
}

function gini(labels: number[]): number {
  if (labels.length === 0) return 0;
  let pos = 0;
  for (const l of labels) if (l === 1) pos++;
  const p = pos / labels.length;
  return 1 - p * p - (1 - p) * (1 - p);
}

function buildDecisionTree(
  X: number[][],
  y: number[],
  depth: number,
  maxDepth: number,
  rand: () => number
): DecisionNode {
  const posCount = y.reduce((s, v) => s + v, 0);
  const prob = y.length ? posCount / y.length : 0;
  if (depth >= maxDepth || y.length < 6 || prob === 0 || prob === 1) {
    return { prob };
  }

  const dim = X[0].length;
  const candidateFeatures: number[] = [];
  const mTry = Math.max(2, Math.floor(Math.sqrt(dim)));
  while (candidateFeatures.length < mTry) {
    const f = Math.floor(rand() * dim);
    if (!candidateFeatures.includes(f)) candidateFeatures.push(f);
  }

  let bestGain = -1;
  let bestFeature = -1;
  let bestThreshold = 0;
  const parentGini = gini(y);

  for (const f of candidateFeatures) {
    const values = X.map((row) => row[f]).sort((a, b) => a - b);
    const step = Math.max(1, Math.floor(values.length / 8));
    for (let idx = step; idx < values.length - 1; idx += step) {
      const thresh = values[idx];
      const leftY: number[] = [];
      const rightY: number[] = [];
      for (let i = 0; i < X.length; i++) {
        if (X[i][f] <= thresh) leftY.push(y[i]);
        else rightY.push(y[i]);
      }
      if (leftY.length === 0 || rightY.length === 0) continue;
      const weighted =
        (leftY.length / y.length) * gini(leftY) + (rightY.length / y.length) * gini(rightY);
      const gain = parentGini - weighted;
      if (gain > bestGain) {
        bestGain = gain;
        bestFeature = f;
        bestThreshold = thresh;
      }
    }
  }

  if (bestFeature === -1 || bestGain <= 0.001) {
    return { prob };
  }

  const leftX: number[][] = [];
  const leftY: number[] = [];
  const rightX: number[][] = [];
  const rightY: number[] = [];
  for (let i = 0; i < X.length; i++) {
    if (X[i][bestFeature] <= bestThreshold) {
      leftX.push(X[i]);
      leftY.push(y[i]);
    } else {
      rightX.push(X[i]);
      rightY.push(y[i]);
    }
  }

  return {
    feature: bestFeature,
    threshold: bestThreshold,
    left: buildDecisionTree(leftX, leftY, depth + 1, maxDepth, rand),
    right: buildDecisionTree(rightX, rightY, depth + 1, maxDepth, rand),
  };
}

function predictTree(row: number[], node: DecisionNode): number {
  if (node.feature === undefined || node.threshold === undefined || !node.left || !node.right) {
    return node.prob ?? 0;
  }
  return row[node.feature] <= node.threshold
    ? predictTree(row, node.left)
    : predictTree(row, node.right);
}

function runRandomForest(trainX: number[][], trainY: number[], testX: number[][]): number[] {
  const rand = createRng(9981);
  const numTrees = 25;
  const trees: DecisionNode[] = [];
  for (let t = 0; t < numTrees; t++) {
    const bootX: number[][] = [];
    const bootY: number[] = [];
    for (let i = 0; i < trainX.length; i++) {
      const idx = Math.floor(rand() * trainX.length);
      bootX.push(trainX[idx]);
      bootY.push(trainY[idx]);
    }
    trees.push(buildDecisionTree(bootX, bootY, 0, 4, rand));
  }
  return testX.map((row) => {
    const sum = trees.reduce((acc, tree) => acc + predictTree(row, tree), 0);
    return Number((sum / trees.length).toFixed(4));
  });
}

// ---------------- K-MEANS CLUSTERING ANOMALY ----------------
function euclidean(a: number[], b: number[]): number {
  let s = 0;
  for (let i = 0; i < a.length; i++) {
    const d = a[i] - b[i];
    s += d * d;
  }
  return Math.sqrt(s);
}

function runKMeansAnomaly(trainX: number[][], testX: number[][]): number[] {
  const k = 2;
  const dim = trainX[0]?.length ?? 0;
  let centroids: number[][] = [
    trainX[0] ? [...trainX[0]] : new Array(dim).fill(0),
    trainX[Math.floor(trainX.length / 2)] ? [...trainX[Math.floor(trainX.length / 2)]] : new Array(dim).fill(1),
  ];

  for (let iter = 0; iter < 15; iter++) {
    const sums = Array.from({ length: k }, () => new Array<number>(dim).fill(0));
    const counts = new Array<number>(k).fill(0);
    for (const row of trainX) {
      const cIdx = euclidean(row, centroids[0]) <= euclidean(row, centroids[1]) ? 0 : 1;
      counts[cIdx]++;
      for (let j = 0; j < dim; j++) sums[cIdx][j] += row[j];
    }
    centroids = sums.map((sum, idx) =>
      counts[idx] > 0 ? sum.map((v) => v / counts[idx]) : centroids[idx]
    );
  }

  // Identify majority cluster as benign baseline
  let c0Count = 0;
  for (const row of trainX) {
    if (euclidean(row, centroids[0]) <= euclidean(row, centroids[1])) c0Count++;
  }
  const normalCentroid = c0Count >= trainX.length / 2 ? centroids[0] : centroids[1];

  const distances = testX.map((row) => euclidean(row, normalCentroid));
  const maxDist = Math.max(...distances, 1);
  return distances.map((d) => Number(Math.min(1, d / (maxDist * 0.65)).toFixed(4)));
}

// ---------------- STATISTICAL Z-SCORE ----------------
function runStatisticalZScore(testX: number[][]): number[] {
  return testX.map((row) => {
    const rmsZ = Math.sqrt(row.reduce((s, v) => s + v * v, 0) / (row.length || 1));
    // Map RMS Z-score via smooth logistic into [0, 1]
    return Number(sigmoid((rmsZ - 1.35) * 2.2).toFixed(4));
  });
}

export function evaluateMLModel(
  algorithm: MLModelEvaluation['algorithm'],
  records: FeatureRecord[],
  datasetName: string,
  dataState: 'DEMO' | 'ANALYZED',
  thresholdOverride?: number
): MLModelEvaluation {
  const splitIdx = Math.max(10, Math.floor(records.length * 0.7));
  const train = records.slice(0, splitIdx);
  const test = records.slice(splitIdx);

  const { normalized: trainX, means, stds } = standardize(train);
  const testX = applyStandardize(test, means, stds);
  const trainY = train.map((r) => r.label);

  let scores: number[];
  let threshold = thresholdOverride ?? 0.5;
  let modelName = 'Isolation Forest';

  switch (algorithm) {
    case 'IsolationForest':
      modelName = 'Isolation Forest (48 trees)';
      threshold = thresholdOverride ?? 0.54;
      scores = runIsolationForest(trainX, testX, threshold);
      break;
    case 'RandomForest':
      modelName = 'Random Forest Classifier (25 trees)';
      threshold = thresholdOverride ?? 0.5;
      scores = runRandomForest(trainX, trainY, testX);
      break;
    case 'LogisticRegression':
      modelName = 'Logistic Regression (L2 Regularized)';
      threshold = thresholdOverride ?? 0.5;
      scores = runLogisticRegression(trainX, trainY, testX);
      break;
    case 'KMeansClustering':
      modelName = 'K-Means Behavioral Clustering';
      threshold = thresholdOverride ?? 0.55;
      scores = runKMeansAnomaly(trainX, testX);
      break;
    case 'StatisticalZScore':
      modelName = 'Multivariate Statistical Z-Score';
      threshold = thresholdOverride ?? 0.55;
      scores = runStatisticalZScore(testX);
      break;
  }

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  const flaggedAnomalies: MLModelEvaluation['flaggedAnomalies'] = [];

  test.forEach((rec, idx) => {
    const score = scores[idx] ?? 0;
    const predicted: 0 | 1 = score >= threshold ? 1 : 0;
    if (predicted === 1 && rec.label === 1) tp++;
    else if (predicted === 1 && rec.label === 0) fp++;
    else if (predicted === 0 && rec.label === 0) tn++;
    else fn++;

    if (predicted === 1 || rec.label === 1) {
      flaggedAnomalies.push({
        recordId: rec.id,
        score,
        label: rec.label === 1 ? 'Malicious' : 'Benign',
        predicted: predicted === 1 ? 'Malicious' : 'Benign',
        summary: rec.summary,
      });
    }
  });

  const total = tp + fp + tn + fn || 1;
  const accuracy = Number(((tp + tn) / total).toFixed(4));
  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 0;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 0;
  const f1Score =
    precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4))
      : 0;
  const falsePositiveRate = fp + tn > 0 ? Number((fp / (fp + tn)).toFixed(4)) : 0;

  flaggedAnomalies.sort((a, b) => b.score - a.score);

  return {
    modelName,
    algorithm,
    datasetName,
    dataState,
    sampleCount: records.length,
    trainCount: train.length,
    testCount: test.length,
    accuracy,
    precision,
    recall,
    f1Score,
    falsePositiveRate,
    confusionMatrix: { tp, fp, tn, fn },
    flaggedAnomalies: flaggedAnomalies.slice(0, 15),
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Parses uploaded CSV or JSON security feature datasets for real ML evaluation.
 */
export function parseFeatureDataset(rawText: string, format: 'csv' | 'json'): FeatureRecord[] {
  const records: FeatureRecord[] = [];
  if (format === 'json') {
    const parsed = JSON.parse(rawText);
    const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed.records) ? parsed.records : [];
    arr.forEach((item: Record<string, unknown>, idx: number) => {
      const f = [
        Number(item.packetsPerSec ?? item.pps ?? item.flow_packets_s ?? 15),
        Number(item.bytesPerSec ?? item.bps ?? item.flow_bytes_s ?? 4000),
        Number(item.failedLogins ?? item.auth_failures ?? 0),
        Number(item.portEntropy ?? item.dst_port_entropy ?? 1.2),
        Number(item.durationSec ?? item.duration ?? 2.0),
        Number(item.payloadEntropy ?? item.entropy ?? 4.0),
      ].map((n) => (Number.isFinite(n) ? n : 0));
      const rawLabel = String(item.label ?? item.attack ?? item.malicious ?? '0').toLowerCase();
      const label: 0 | 1 =
        rawLabel === '1' || rawLabel === 'true' || rawLabel === 'malicious' || rawLabel === 'attack'
          ? 1
          : 0;
      records.push({
        id: String(item.id ?? `UPLOAD-${idx + 1}`),
        features: f,
        label,
        summary: String(item.summary ?? item.attack_type ?? (label ? 'Labeled anomaly record' : 'Labeled benign record')),
      });
    });
    return records;
  }

  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return records;

  const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(',').map((c) => c.trim());
    if (cols.length < 4) continue;
    const getNum = (names: string[], fallbackIdx: number) => {
      const idx = headers.findIndex((h) => names.includes(h));
      const val = Number(cols[idx >= 0 ? idx : fallbackIdx]);
      return Number.isFinite(val) ? val : 0;
    };
    const labelIdx = headers.findIndex((h) => ['label', 'attack', 'malicious', 'class'].includes(h));
    const rawLabel = (cols[labelIdx >= 0 ? labelIdx : cols.length - 1] ?? '0').toLowerCase();
    const label: 0 | 1 =
      rawLabel === '1' || rawLabel === 'true' || rawLabel === 'malicious' || rawLabel === 'attack'
        ? 1
        : 0;

    records.push({
      id: `CSV-ROW-${i}`,
      features: [
        getNum(['packets_per_sec', 'packetspersec', 'pps'], 0),
        getNum(['bytes_per_sec', 'bytespersec', 'bps'], 1),
        getNum(['failed_logins', 'failedlogins', 'auth_failures'], 2),
        getNum(['port_entropy', 'portentropy'], 3),
        getNum(['duration', 'duration_sec', 'durationsec'], 4),
        getNum(['payload_entropy', 'payloadentropy', 'entropy'], 5),
      ],
      label,
      summary: label ? 'Uploaded dataset threat sample' : 'Uploaded dataset baseline sample',
    });
  }
  return records;
}

/**
 * Security Health Score (0-100) calculated directly from real platform records
 * with transparent factor explanations.
 */
export function calculateSecurityHealthScore(input: {
  threats: ThreatEvent[];
  incidents: SecurityIncident[];
  vulnerabilities: VulnerabilityRecord[];
  assets: AuthorizedAsset[];
}): HealthScoreBreakdown {
  let score = 100;
  const factors: HealthScoreBreakdown['factors'] = [];

  const activeCriticalThreats = input.threats.filter(
    (t) => t.severity === 'Critical' && (t.status === 'Active' || t.status === 'Investigating')
  ).length;
  const activeHighThreats = input.threats.filter(
    (t) => t.severity === 'High' && (t.status === 'Active' || t.status === 'Investigating')
  ).length;
  const threatPenalty = Math.min(35, activeCriticalThreats * 10 + activeHighThreats * 4);
  score -= threatPenalty;
  factors.push({
    label: 'Active High-Severity Threats',
    impact: -threatPenalty,
    status: activeCriticalThreats > 0 ? 'Critical' : activeHighThreats > 1 ? 'Warning' : 'Healthy',
    detail:
      threatPenalty === 0
        ? 'No unmitigated critical or high threats active.'
        : `${activeCriticalThreats} critical and ${activeHighThreats} high severity threats awaiting containment.`,
  });

  const openP1Incidents = input.incidents.filter(
    (i) => i.priority === 'P1' && !['Resolved', 'False Positive'].includes(i.status)
  ).length;
  const openOtherIncidents = input.incidents.filter(
    (i) => i.priority !== 'P1' && !['Resolved', 'False Positive'].includes(i.status)
  ).length;
  const incidentPenalty = Math.min(25, openP1Incidents * 9 + openOtherIncidents * 2);
  score -= incidentPenalty;
  factors.push({
    label: 'Incident Response Backlog',
    impact: -incidentPenalty,
    status: openP1Incidents > 0 ? 'Critical' : openOtherIncidents > 3 ? 'Warning' : 'Healthy',
    detail: `${openP1Incidents} open P1 incidents and ${openOtherIncidents} active lower-priority cases.`,
  });

  const kevVulns = input.vulnerabilities.filter((v) => v.kevListed).length;
  const critVulns = input.vulnerabilities.filter((v) => v.severity === 'Critical').length;
  const vulnPenalty = Math.min(25, kevVulns * 6 + critVulns * 4);
  score -= vulnPenalty;
  factors.push({
    label: 'Vulnerability & KEV Exposure',
    impact: -vulnPenalty,
    status: kevVulns > 0 || critVulns > 1 ? 'Critical' : critVulns > 0 ? 'Warning' : 'Healthy',
    detail: `${critVulns} critical CVEs tracked (${kevVulns} listed in CISA KEV catalog).`,
  });

  const unauthorizedAssets = input.assets.filter((a) => !a.authorized).length;
  const assetPenalty = Math.min(15, unauthorizedAssets * 5);
  score -= assetPenalty;
  factors.push({
    label: 'Asset Authorization Coverage',
    impact: -assetPenalty,
    status: unauthorizedAssets > 0 ? 'Warning' : 'Healthy',
    detail:
      unauthorizedAssets === 0
        ? `All ${input.assets.length} monitored assets verified as authorized.`
        : `${unauthorizedAssets} asset(s) pending authorization attestation.`,
  });

  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const grade: HealthScoreBreakdown['grade'] =
    clamped >= 90 ? 'A' : clamped >= 78 ? 'B' : clamped >= 65 ? 'C' : clamped >= 50 ? 'D' : 'F';

  return { score: clamped, grade, factors };
}

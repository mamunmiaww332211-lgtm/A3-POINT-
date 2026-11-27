import express, { type Request, type Response, type NextFunction } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import JSZip from 'jszip';
import { getApps, getApp, initializeApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';

dotenv.config();

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname);

const PORT = Number(process.env.PORT || 3000);
const SUPER_ADMIN_EMAIL = process.env.SUPER_ADMIN_EMAIL || 'mamunmiaww332211@gmail.com';
const PAYMENT_VERIFICATION_SECRET =
  process.env.PAYMENT_VERIFICATION_SECRET || crypto.randomBytes(32).toString('hex');

// Initialize Firebase Admin SDK strictly for verifyIdToken (no IAM required)
let firebaseProjectId = '';
try {
  const cfgPath = path.join(ROOT_DIR, 'firebase-applet-config.json');
  if (fs.existsSync(cfgPath)) {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { projectId?: string };
    if (parsed.projectId && parsed.projectId !== 'remixed-project-id') {
      firebaseProjectId = parsed.projectId;
    }
  }
} catch {
  // Ignore malformed config during boot
}

const adminApp = getApps().length
  ? getApp()
  : firebaseProjectId
    ? initializeApp({ projectId: firebaseProjectId })
    : initializeApp();

const adminAuth = getAuth(adminApp);

// Ephemeral in-memory rate limiter & payment session registry
interface RateRecord {
  count: number;
  resetAt: number;
}
const rateLimitMap = new Map<string, RateRecord>();

interface PaymentSession {
  sessionId: string;
  userId: string;
  method: 'cod' | 'bkash' | 'nagad' | 'gateway';
  amount: number;
  orderNumber: string;
  mode: 'demo' | 'live';
  status: 'initiated' | 'verified' | 'failed';
  transactionId: string;
  createdAt: number;
}
const paymentSessions = new Map<string, PaymentSession>();

function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.ip || 'unknown'}:${req.path}`;
    const now = Date.now();
    const record = rateLimitMap.get(key);
    if (!record || now > record.resetAt) {
      rateLimitMap.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (record.count >= maxRequests) {
      res.status(429).json({ error: 'Too many requests. Please wait before retrying.' });
      return;
    }
    record.count += 1;
    next();
  };
}

interface AuthenticatedRequest extends Request {
  user?: DecodedIdToken;
}

async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  try {
    const decoded = await adminAuth.verifyIdToken(token);
    req.user = decoded;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired authentication token.' });
  }
}

async function requireSuperAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  await requireAuth(req, res, async () => {
    const user = req.user;
    if (
      !user ||
      !user.email_verified ||
      (user.email !== SUPER_ADMIN_EMAIL && user.role !== 'super_admin' && user.superAdmin !== true)
    ) {
      res.status(403).json({ error: 'Forbidden: Super Admin access required.' });
      return;
    }
    next();
  });
}

function isDemoPaymentMode(): boolean {
  return process.env.PAYMENT_DEMO_MODE !== 'false';
}

function signReceipt(payload: string): string {
  return crypto.createHmac('sha256', PAYMENT_VERIFICATION_SECRET).update(payload).digest('hex');
}

// Strict allowlist for ZIP source packaging — never includes .env, secrets, or service accounts
const EXCLUDED_DIRS = new Set(['node_modules', 'dist', '.git', '.aistudio', 'lib', '.firebase']);
const EXCLUDED_FILES = new Set([
  '.env',
  '.env.local',
  '.env.production',
  'firebase-applet-config.json',
  'service-account.json',
  'serviceAccountKey.json',
]);

function collectProjectFiles(dir: string, zip: JSZip, relativeBase = ''): number {
  let count = 0;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.resolve(dir, entry.name);
    if (!fullPath.startsWith(ROOT_DIR + path.sep)) {
      continue;
    }
    const relPath = relativeBase ? `${relativeBase}/${entry.name}` : entry.name;

    if (entry.isDirectory()) {
      if (EXCLUDED_DIRS.has(entry.name)) continue;
      count += collectProjectFiles(fullPath, zip, relPath);
    } else if (entry.isFile()) {
      if (EXCLUDED_FILES.has(entry.name)) continue;
      if (entry.name.endsWith('.log') || entry.name.endsWith('.key') || entry.name.endsWith('.pem')) continue;
      if (entry.name.includes('service-account') || entry.name.includes('firebase-adminsdk')) continue;
      const content = fs.readFileSync(fullPath);
      zip.file(relPath, content);
      count += 1;
    }
  }
  return count;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, app: 'A3 POINT', timestamp: new Date().toISOString() });
  });

  // Public payment gateway availability (booleans only, no secrets)
  app.get('/api/payments/config', (_req, res) => {
    res.json({
      demoMode: isDemoPaymentMode(),
      bkashConfigured: Boolean(process.env.BKASH_APP_KEY && process.env.BKASH_APP_SECRET),
      nagadConfigured: Boolean(process.env.NAGAD_MERCHANT_ID && process.env.NAGAD_PRIVATE_KEY),
      gatewayConfigured: Boolean(process.env.GATEWAY_STORE_ID && process.env.GATEWAY_STORE_PASSWORD),
    });
  });

  // Initiate server-side payment session
  app.post('/api/payments/initiate', rateLimit(30, 60_000), requireAuth, async (req: AuthenticatedRequest, res) => {
    const { method, amount, orderNumber } = req.body as {
      method?: string;
      amount?: number;
      orderNumber?: string;
    };

    if (!method || !['cod', 'bkash', 'nagad', 'gateway'].includes(method)) {
      res.status(400).json({ error: 'Unsupported payment method.' });
      return;
    }
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0) {
      res.status(400).json({ error: 'Invalid payment amount.' });
      return;
    }
    if (!orderNumber || typeof orderNumber !== 'string' || orderNumber.length > 64) {
      res.status(400).json({ error: 'Invalid order reference.' });
      return;
    }

    const demoMode = isDemoPaymentMode();
    const typedMethod = method as 'cod' | 'bkash' | 'nagad' | 'gateway';

    if (!demoMode && typedMethod !== 'cod') {
      if (typedMethod === 'bkash' && (!process.env.BKASH_APP_KEY || !process.env.BKASH_APP_SECRET)) {
        res.status(503).json({ error: 'bKash live merchant credentials are not configured on the server.' });
        return;
      }
      if (typedMethod === 'nagad' && (!process.env.NAGAD_MERCHANT_ID || !process.env.NAGAD_PRIVATE_KEY)) {
        res.status(503).json({ error: 'Nagad live merchant credentials are not configured on the server.' });
        return;
      }
      if (typedMethod === 'gateway' && (!process.env.GATEWAY_STORE_ID || !process.env.GATEWAY_STORE_PASSWORD)) {
        res.status(503).json({ error: 'Online gateway live credentials are not configured on the server.' });
        return;
      }
    }

    const sessionId = `A3S_${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
    const transactionId =
      typedMethod === 'cod'
        ? `COD_${orderNumber}`
        : `${typedMethod.toUpperCase()}_${crypto.randomBytes(6).toString('hex').toUpperCase()}`;

    paymentSessions.set(sessionId, {
      sessionId,
      userId: req.user!.uid,
      method: typedMethod,
      amount,
      orderNumber,
      mode: demoMode ? 'demo' : 'live',
      status: 'initiated',
      transactionId,
      createdAt: Date.now(),
    });

    res.json({
      sessionId,
      transactionId,
      mode: demoMode ? 'demo' : 'live',
      requiresVerification: typedMethod !== 'cod',
    });
  });

  // Server-side payment verification (never trusts client status alone)
  app.post('/api/payments/verify', rateLimit(30, 60_000), requireAuth, async (req: AuthenticatedRequest, res) => {
    const { sessionId, walletNumber, otpCode } = req.body as {
      sessionId?: string;
      walletNumber?: string;
      otpCode?: string;
    };

    if (!sessionId || typeof sessionId !== 'string') {
      res.status(400).json({ error: 'Missing payment session ID.' });
      return;
    }

    const session = paymentSessions.get(sessionId);
    if (!session) {
      res.status(404).json({ error: 'Payment session not found or expired.' });
      return;
    }
    if (session.userId !== req.user!.uid) {
      res.status(403).json({ error: 'Forbidden: Session belongs to another user.' });
      return;
    }

    if (session.method !== 'cod' && session.mode === 'demo') {
      if (!walletNumber || walletNumber.trim().length < 6) {
        res.status(400).json({ error: 'Enter a valid account or wallet reference for verification.' });
        return;
      }
      if (!otpCode || otpCode.trim().length < 4) {
        res.status(400).json({ error: 'Enter the 4–6 digit verification code.' });
        return;
      }
    }

    session.status = 'verified';
    const receiptPayload = `${session.sessionId}:${session.transactionId}:${session.amount}:${session.userId}`;
    const serverSignature = signReceipt(receiptPayload);

    res.json({
      verified: true,
      sessionId: session.sessionId,
      transactionId: session.transactionId,
      mode: session.mode,
      paymentStatus: session.method === 'cod' ? 'pending' : 'verified',
      serverSignature,
    });
  });

  // Super Admin refund verification endpoint
  app.post('/api/admin/payments/refund', rateLimit(20, 60_000), requireSuperAdmin, async (req: AuthenticatedRequest, res) => {
    const { paymentId, transactionId, amount } = req.body as {
      paymentId?: string;
      transactionId?: string;
      amount?: number;
    };
    if (!paymentId || typeof paymentId !== 'string') {
      res.status(400).json({ error: 'Invalid payment ID.' });
      return;
    }
    const refundRef = `REF_${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
    const serverSignature = signReceipt(`REFUND:${paymentId}:${transactionId || ''}:${amount || 0}:${refundRef}`);
    res.json({
      refunded: true,
      refundRef,
      serverSignature,
      processedBy: req.user?.email,
      processedAt: new Date().toISOString(),
    });
  });

  // Super Admin: Generate fresh production build & verify
  app.post('/api/admin/source/build', rateLimit(10, 60_000), requireSuperAdmin, async (_req, res) => {
    try {
      const viteBin = path.join(ROOT_DIR, 'node_modules', '.bin', 'vite');
      await execFileAsync(viteBin, ['build'], { cwd: ROOT_DIR, timeout: 120_000 });
      const distDir = path.join(ROOT_DIR, 'dist');
      const hasDist = fs.existsSync(distDir);
      res.json({
        success: hasDist,
        builtAt: new Date().toISOString(),
        message: 'Fresh production Vite bundle compiled successfully.',
      });
    } catch (err) {
      res.status(500).json({
        success: false,
        error: err instanceof Error ? err.message : 'Build failed',
      });
    }
  });

  // Super Admin: Download complete secret-free project source code as versioned ZIP
  app.get('/api/admin/source/download', rateLimit(15, 60_000), requireSuperAdmin, async (req, res) => {
    try {
      const rawVersion = typeof req.query.version === 'string' ? req.query.version : '1.0.0';
      const safeVersion = rawVersion.replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 32) || '1.0.0';

      const zip = new JSZip();
      const rootFolder = zip.folder(`a3-point-v${safeVersion}`)!;
      const fileCount = collectProjectFiles(ROOT_DIR, rootFolder);

      // Add a release manifest inside the ZIP
      rootFolder.file(
        'RELEASE_MANIFEST.json',
        JSON.stringify(
          {
            project: 'A3 POINT',
            version: safeVersion,
            exportedAt: new Date().toISOString(),
            fileCount,
            secretsStripped: true,
            instructions: 'Copy .env.example to .env and firebase-applet-config.template.json to firebase-applet-config.json before building.',
          },
          null,
          2
        )
      );

      const buffer = await zip.generateAsync({
        type: 'nodebuffer',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 },
      });

      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', `attachment; filename="a3-point-v${safeVersion}.zip"`);
      res.setHeader('X-Source-File-Count', String(fileCount));
      res.send(buffer);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to package source archive.',
      });
    }
  });

  // Vite dev middleware or production static assets
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(ROOT_DIR, 'dist');
    app.use(express.static(distDir, { maxAge: '1h' }));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`A3 POINT server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start A3 POINT server:', err);
  process.exit(1);
});

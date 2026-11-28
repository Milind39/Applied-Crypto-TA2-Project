import { Request, Response, NextFunction } from 'express';
import {
  decryptTransportPayload,
  encryptTransportPayload,
  getTransportSession,
} from '../ca/pq-transport';

/**
 * Express middleware that transparently decrypts PQ-encrypted request bodies
 * and encrypts JSON responses when a valid X-PQ-Session or pqTransport envelope
 * is present.
 */
export async function pqTransportMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  // Never intercept transport bootstrap endpoints
  if (req.path.startsWith('/api/transport/')) {
    return next();
  }

  const headerSessionId = req.headers['x-pq-session'];
  const hasEncryptedBody =
    req.body && typeof req.body === 'object' && req.body.pqTransport === true;

  if (!headerSessionId && !hasEncryptedBody) {
    return next();
  }

  let activeSessionId: string | null =
    typeof headerSessionId === 'string' && headerSessionId.trim()
      ? headerSessionId.trim()
      : null;

  if (hasEncryptedBody) {
    try {
      const { sessionId, data } = await decryptTransportPayload(req.body);
      if (activeSessionId && activeSessionId !== sessionId) {
        res.status(400).json({ error: 'PQ transport session mismatch' });
        return;
      }
      activeSessionId = sessionId;
      req.body = data;
    } catch (err) {
      res.status(400).json({
        error: `PQ transport decryption failed: ${(err as Error).message}`,
      });
      return;
    }
  } else if (activeSessionId) {
    // Validate session exists even on GET/HEAD/DELETE without body
    if (!getTransportSession(activeSessionId)) {
      res.status(401).json({ error: 'Invalid or expired PQ transport session' });
      return;
    }
  }

  if (activeSessionId) {
    const originalJson = res.json.bind(res);
    const sid = activeSessionId;
    let encryptedOnce = false;

    res.json = ((body: any): Response => {
      if (encryptedOnce) {
        return originalJson(body);
      }
      encryptedOnce = true;

      encryptTransportPayload(sid, body)
        .then((envelope) => {
          originalJson(envelope);
        })
        .catch(() => {
          res.status(500);
          originalJson({ error: 'PQ transport response encryption failed' });
        });

      return res;
    }) as typeof res.json;
  }

  next();
}

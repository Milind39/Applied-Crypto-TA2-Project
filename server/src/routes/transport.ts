import { Router, Request, Response } from 'express';
import { body, validationResult } from 'express-validator';
import {
  completeTransportHandshake,
  createTransportChallenge,
  getTransportPublicKey,
} from '../ca/pq-transport';

const router = Router();

// GET /api/transport/public-key
router.get('/public-key', (_req: Request, res: Response) => {
  try {
    res.json({
      serverPublicKey: getTransportPublicKey(),
      signatureAlgorithm: 'ML-DSA-65',
      kemAlgorithm: 'ML-KEM-768',
      aeadAlgorithm: 'AES-256-GCM',
      kdfAlgorithm: 'HKDF-SHA-256',
    });
  } catch {
    res.status(500).json({ error: 'PQ transport not initialized' });
  }
});

// GET /api/transport/challenge
router.get('/challenge', async (_req: Request, res: Response) => {
  try {
    const challenge = await createTransportChallenge();
    res.json(challenge);
  } catch (err) {
    console.error('[PQ-Transport] Challenge error:', (err as Error).message);
    res.status(500).json({ error: 'Failed to create PQ transport challenge' });
  }
});

// POST /api/transport/handshake
router.post(
  '/handshake',
  [
    body('handshakeId').isUUID().withMessage('Valid handshakeId required'),
    body('ciphertext').isString().notEmpty().withMessage('ML-KEM ciphertext required'),
  ],
  async (req: Request, res: Response): Promise<void> => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      res.status(400).json({ errors: errors.array() });
      return;
    }

    const { handshakeId, ciphertext } = req.body;
    try {
      const confirmationEnvelope = await completeTransportHandshake(
        handshakeId,
        ciphertext
      );
      res.status(201).json(confirmationEnvelope);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  }
);

export default router;

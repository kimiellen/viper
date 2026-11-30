/**
 * Pinned MV3 dev key (vipper M40 scheme): the extension ID is derived
 * from this public key, so every dev install gets the SAME fixed ID —
 * which the native messaging manifest's `allowed_origins` pins.
 * Dev-only. Deliberate tradeoff: the matching private key
 * (dev-key/dev.pem) is committed to this repo on purpose — it only
 * pins the dev extension ID (it guards no user data), and sharing it
 * lets every personal device pack the extension with the same ID.
 */
export const DEV_EXTENSION_KEY = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA62B6q6qRtB/eQJo3cxNeR1GBiF/9CW+oaCA3GdaGJ4ZJU+WfFJW8UZ4HDIA4/0u6NkljO/ibFawPPnaRFvc5RR6gg8VtfDS3lj09/0AsRKx6t0LaXMy/kWECtDYXf2OSF7lb/56oAwO4dMYHL244rRHeHVczYuEgayf93becIBiKuwBzGpyJ/h0kvSnF5bkwkXydZaP9VZMWl4C3vTtzwykCMQ3XMzU+54IjZBDf/xDNUHUg1XS6Q8MJvbeWoTvs5UGfIE3A3zJ21InPiKoV1VOptgAF4/YW+1Huul6rwK/LI188WbKp4q8bl0PujLMX67Xh7rX5WNhc1F+UaLbRAQIDAQAB';

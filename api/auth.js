// api/auth.js — CommonJS format, most reliable on Vercel
// Uses Supabase Admin API to create users, bypassing email signup restrictions.

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST')   return res.status(405).json({ error: 'Method not allowed' });

  const SUPABASE_URL = process.env.SUPABASE_URL;
  const SERVICE_KEY  = process.env.SUPABASE_SERVICE_KEY;

  if (!SUPABASE_URL || !SERVICE_KEY) {
    return res.status(503).json({
      error: 'Server not configured. Add SUPABASE_URL and SUPABASE_SERVICE_KEY in Vercel → Settings → Environment Variables.'
    });
  }

  // Parse body — Vercel auto-parses JSON but guard against edge cases
  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { return res.status(400).json({ error: 'Invalid JSON' }); }
  }
  if (!body) return res.status(400).json({ error: 'Empty request body' });

  const { action, username, password } = body;

  if (!action || !username || !password) {
    return res.status(400).json({ error: 'Missing fields: action, username, password' });
  }

  // Validate
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
    return res.status(400).json({ error: 'Invalid username. Use 3–30 letters, numbers, or underscores.' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }

  if (action !== 'signup') {
    return res.status(400).json({ error: 'Invalid action.' });
  }

  const email = username.toLowerCase() + '@pokevault.app';
  const adminHeaders = {
    'apikey':        SERVICE_KEY,
    'Authorization': `Bearer ${SERVICE_KEY}`,
    'Content-Type':  'application/json',
  };

  // Create user via Admin API — ignores email signup enabled/disabled setting
  let createData;
  try {
    const createRes = await fetch(`${SUPABASE_URL}/auth/v1/admin/users`, {
      method:  'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        email,
        password,
        email_confirm: true,
        user_metadata: { username },
      }),
    });
    createData = await createRes.json();

    if (!createRes.ok) {
      const detail = createData?.message || createData?.msg || JSON.stringify(createData);
      const isTaken = detail.toLowerCase().includes('already registered')
                   || detail.toLowerCase().includes('already exists')
                   || detail.toLowerCase().includes('duplicate');
      return res.status(createRes.status).json({
        error: isTaken ? 'That username is already taken. Try another.' : detail
      });
    }
  } catch (e) {
    return res.status(502).json({ error: 'Could not reach Supabase: ' + e.message });
  }

  // Auto sign-in
  try {
    const signInRes = await fetch(`${SUPABASE_URL}/auth/v1/token?grant_type=password`, {
      method:  'POST',
      headers: {
        'apikey':       SERVICE_KEY,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email, password }),
    });
    const signInData = await signInRes.json();

    if (signInRes.ok && signInData.access_token) {
      return res.status(200).json({
        created:       true,
        autoSignIn:    true,
        access_token:  signInData.access_token,
        refresh_token: signInData.refresh_token,
        expires_in:    signInData.expires_in,
      });
    }
  } catch (_) { /* fall through to manual sign-in prompt */ }

  return res.status(200).json({ created: true, autoSignIn: false });
};

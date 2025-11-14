require('dotenv').config()
const express = require('express')
const jwt = require('jsonwebtoken')
const admin = require('firebase-admin')
const path = require('path')
const crypto = require('crypto')
const cors = require('cors')
const rateLimit = require('express-rate-limit')
const fetch = require('node-fetch')
const dns = require('dns').promises
const serviceAccount = require('./firebase-service-key.json')

const app = express()
app.use(express.json())

if (!admin.apps.length) {
  const serviceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    ? JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON)
    : require('./firebase-service-key.json')

  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  })
}


const db = admin.firestore()
db.settings({ ignoreUndefinedProperties: true })

const JWT_SECRET = process.env.JWT_SECRET
const ADMIN_TOKEN = process.env.ADMIN_TOKEN
const FRONTEND_URL = process.env.FRONTEND_URL
const IP_HASH_SECRET = process.env.IP_HASH_SECRET
const ADMIN_WEBHOOK = process.env.ADMIN_WEBHOOK
const VPN_LIST_URL = process.env.VPN_LIST_URL || ''
const ROTATION_WINDOW_DAYS = Number(process.env.ROTATION_WINDOW_DAYS || '3')
const AUTO_UNBAN_INTERVAL_MS = Number(process.env.AUTO_UNBAN_INTERVAL_MS || String(24 * 60 * 60 * 1000))
const CLEANUP_RETENTION_MS = Number(process.env.CLEANUP_RETENTION_MS || String(90 * 24 * 60 * 60 * 1000))

if (!JWT_SECRET || !ADMIN_TOKEN || !FRONTEND_URL || !IP_HASH_SECRET) {
  throw new Error('Missing required environment variables')
}

function hashVal(v) {
  return crypto.createHmac('sha256', IP_HASH_SECRET).update(String(v || '')).digest('hex')
}

function randChars(len) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  let out = ''
  while (out.length < len) {
    const b = crypto.randomBytes(1)[0]
    if (b < 256 - (256 % chars.length)) out += chars[b % chars.length]
  }
  return out
}

function aesEncrypt(text, key) {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', crypto.createHash('sha256').update(key).digest(), iv)
  const enc = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return iv.toString('hex') + ':' + enc.toString('hex') + ':' + tag.toString('hex')
}

function aesDecrypt(payload, key) {
  const parts = String(payload).split(':')
  if (parts.length !== 3) throw new Error('bad payload')
  const iv = Buffer.from(parts[0], 'hex')
  const enc = Buffer.from(parts[1], 'hex')
  const tag = Buffer.from(parts[2], 'hex')
  const decipher = crypto.createDecipheriv('aes-256-gcm', crypto.createHash('sha256').update(key).digest(), iv)
  decipher.setAuthTag(tag)
  return (Buffer.concat([decipher.update(enc), decipher.final()])).toString('utf8')
}

async function sendAlert(type, data) {
  try {
    await db.collection('alerts').add({ type, data, ts: admin.firestore.FieldValue.serverTimestamp() })
  } catch (e) {}
  if (ADMIN_WEBHOOK) {
    try {
      await fetch(ADMIN_WEBHOOK, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type, data, ts: Date.now() }) })
    } catch (e) {}
  }
}

const BAN_PERIOD_MS = 30 * 24 * 60 * 60 * 1000

async function addBan(rawIp, userId, meta = {}) {
  const now = Date.now()
  const batch = db.batch()
  const ipHash = rawIp ? hashVal(rawIp) : null
  if (ipHash) batch.set(db.collection('blacklist').doc(`ip_${ipHash}`), { banned: true, createdAt: now, expiresAt: now + BAN_PERIOD_MS, meta }, { merge: true })
  if (userId) batch.set(db.collection('blacklist').doc(`user_${userId}`), { banned: true, createdAt: now, expiresAt: now + BAN_PERIOD_MS, meta }, { merge: true })
  await batch.commit()
  await sendAlert('ban_created', { ipHash, userId, meta, at: now })
}

async function removeBanDoc(docId) {
  try { await db.collection('blacklist').doc(docId).delete() } catch (e) {}
}

async function isBanned(rawIp, userId) {
  const now = Date.now()
  if (rawIp) {
    const d = await db.collection('blacklist').doc(`ip_${hashVal(rawIp)}`).get()
    if (d.exists) {
      const data = d.data()
      if (data.banned && (!data.expiresAt || now < data.expiresAt)) return true
    }
  }
  if (userId) {
    const d = await db.collection('blacklist').doc(`user_${userId}`).get()
    if (d.exists) {
      const data = d.data()
      if (data.banned && (!data.expiresAt || now < data.expiresAt)) return true
    }
  }
  return false
}

let vpnIpCache = new Set()
let vpnPrefixes = ['datacenter', 'proxy', 'vpn', 'tor', 'cloud', 'amazonaws', 'digitalocean', 'vultr', 'linode', 'hetzner']

async function updateVpnList() {
  try {
    if (!VPN_LIST_URL) return
    const res = await fetch(VPN_LIST_URL, { timeout: 10000 })
    if (!res.ok) return
    const text = await res.text()
    const lines = text.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
    vpnIpCache = new Set(lines)
    await db.collection('meta').doc('vpn').set({ updatedAt: Date.now(), count: lines.length }, { merge: true })
  } catch (e) {}
}

async function ipLooksLikeVpn(ip, userAgent, headers) {
  try {
    if (vpnIpCache.has(ip)) return true
    const ua = (userAgent || '').toLowerCase()
    for (const p of vpnPrefixes) if (ua.includes(p)) return true
    if (headers['x-forwarded-for'] && headers['x-forwarded-for'].split(',').length > 1) return true
    try {
      const rev = await dns.reverse(ip).catch(() => [])
      if (rev.some(h => /amazonaws|digitalocean|vultr|linode|cloud|cloudflare/i.test(h))) return true
    } catch (e) {}
    return false
  } catch (e) { return false }
}

function fingerprint(req) {
  return hashVal((req.headers['user-agent'] || '') + '|' + (req.headers['accept-language'] || '') + '|' + (req.headers['sec-ch-ua'] || '') + '|' + (req.headers['sec-ch-ua-platform'] || '') + '|' + (req.headers['dnt'] || '') + '|' + (req.headers['x-hwid'] || '') + '|' + req.ip)
}

function deviceId(req) {
  return hashVal((req.headers['x-hwid'] || '') + '|' + (req.headers['x-device-id'] || '') + '|' + (req.headers['x-peer-id'] || ''))
}

function deriveRotationSecrets(baseSecret) {
  const arr = []
  for (let i = 0; i < ROTATION_WINDOW_DAYS; i++) {
    const day = new Date(Date.now() - i * 24 * 60 * 60 * 1000).toISOString().slice(0, 10)
    arr.push(crypto.createHmac('sha256', baseSecret).update(day).digest('hex'))
  }
  return arr
}

function signJwt(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: 'HS256' })
}

function verifyJwt(token, baseSecret) {
  const secs = deriveRotationSecrets(baseSecret)
  for (const s of secs) {
    try {
      return jwt.verify(token, s, { algorithms: ['HS256'] })
    } catch (e) {
    }
  }
  throw new Error('invalid token')
}

const issueLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 6, keyGenerator: (req) => req.body.userId || req.ip, message: { success: false, message: 'Too many requests' } })
const validateLimiter = rateLimit({ windowMs: 60 * 1000, max: 40, keyGenerator: (req) => req.body.userId || req.ip, message: { success: false, message: 'Too many validation attempts' } })

app.use(cors({ origin: [FRONTEND_URL, 'newkey-a32b0.firebaseapp.com', 'https://www.roblox.com', 'http://localhost:3000'], credentials: true }))
app.set('trust proxy', true)

const trapPaths = new Set(['/admin', '/root', '/console', '/manage', '/debug', '/config', '/.env', '/.git'])

app.use(async (req, res, next) => {
  try {
    if (trapPaths.has(req.path)) {
      await addBan(req.ip, req.body?.userId, { trap: req.path })
      await new Promise(r => setTimeout(r, 200 + Math.floor(Math.random() * 400)))
      return res.json({ ok: true })
    }
    const ua = req.headers['user-agent'] || ''
    const ip = req.ip
    const uid = req.body?.userId || req.query?.userId
    if (await isBanned(ip, uid)) {
      await new Promise(r => setTimeout(r, 150 + Math.floor(Math.random() * 300)))
      return res.json({ ok: true })
    }
    if (await ipLooksLikeVpn(ip, ua, req.headers)) {
      await addBan(ip, uid, { reason: 'vpn_suspected', ua })
      await new Promise(r => setTimeout(r, 200 + Math.floor(Math.random() * 300)))
      return res.json({ ok: true })
    }
    const rscore = (/curl|wget|python|scraper|bot|headless|phantom|selenium/i.test(ua) ? 80 : 0) + (/mozilla|chrome|safari|firefox|edg/i.test(ua) ? 0 : 20)
    if (rscore > 60) {
      await addBan(ip, uid, { reason: 'automation_agent', ua })
      await sendAlert('automation_detected', { ip: hashVal(ip), ua, uid })
      await new Promise(r => setTimeout(r, 200 + Math.floor(Math.random() * 300)))
      return res.json({ ok: true })
    }
    next()
  } catch (e) { next() }
})

async function getKeyByField(field, value) {
  try {
    const snapshot = await db
      .collection('keys')
      .where(field, '==', value)
      .limit(1)
      .get()

    if (snapshot.empty) return null
    const doc = snapshot.docs[0]
    return { id: doc.id, ...doc.data() }
  } catch (e) {
    return null
  }
}


async function recordReplay(tokenHash, ttlMs = 10 * 60 * 1000) {
  try {
    await db.collection('replays').doc(tokenHash).set(
      {
        at: Date.now(),
        expireAt: Date.now() + ttlMs
      },
      { merge: true }
    )
  } catch (e) {}
}


async function seenReplay(tokenHash) {
  try {
    const d = await db.collection('replays').doc(tokenHash).get()
    if (!d.exists) return false
    const data = d.data()
    return (
      data &&
      data.at &&
      data.expireAt &&
      Date.now() < data.expireAt
    )
  } catch (e) {
    return false
  }
}

async function revokeKeyPropagation(keyId, meta = {}) {
  try {
    await db.collection('revocations').doc(keyId).set({
      revokedAt: Date.now(),
      meta
    })
    await sendAlert('key_revoked', { keyId, meta })
  } catch (e) {}
}


async function generateHoneyTokens(limit = 10) {
  try {
    const batch = db.batch()

    for (let i = 0; i < limit; i++) {
      const k = randChars(32)
      const sh = hashVal(k + Date.now())
      const doc = db.collection('decoys').doc(sh)

      batch.set(
        doc,
        {
          kHash: sh,
          createdAt: Date.now(),
          fake: true
        },
        { merge: true }
      )
    }

    await batch.commit()
  } catch (e) {}
}

function thriftDelay(base = 80) {
  return new Promise((r) =>
    setTimeout(r, base + Math.floor(Math.random() * 300))
  )
}
app.use(express.static('public'));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'))
})

app.post('/issueKey', issueLimiter, async (req, res) => {
  try {
    const { userId, expiresInDays = 1, tier = 'default' } = req.body
    if (!userId) return res.status(400).json({ success: false })
    const ip = req.ip
    const fp = fingerprint(req)
    const dev = deviceId(req)
    if (await isBanned(ip, userId)) return res.status(403).json({ success: false })
    if (await getKeyByField('userId', userId)) return res.status(409).json({ success: false })
    if (await getKeyByField('revokedUser', userId)) return res.status(403).json({ success: false })
    const plainKey = randChars(48)
    const perKeySecret = crypto.createHmac('sha256', JWT_SECRET).update(String(Date.now()) + randChars(6)).digest('hex')
    const encryptedKey = aesEncrypt(plainKey, perKeySecret)
    const rotationSecrets = deriveRotationSecrets(JWT_SECRET)
    const tokenPayload = { k: hashVal(plainKey), uid: userId, ip: hashVal(ip), fp, dev, tier, s: Date.now() }
    const token = jwt.sign(tokenPayload, rotationSecrets[0], { algorithm: 'HS256', expiresIn: `${expiresInDays}d` })
    await db.collection('keys').add({
      encKey: encryptedKey,
      secret: perKeySecret,
      token,
      userId,
      ipHash: hashVal(ip),
      fingerprint: fp,
      deviceId: dev,
      issuedAt: Date.now(),
      expiresInDays,
      revoked: false,
      meta: { tier, usage: 0 },
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    })
    await sendAlert('key_issued', { userId: userId, tier })
    await thriftDelay()
    return res.json({ success: true, key: plainKey, expiresInDays })
  } catch (e) {
    await sendAlert('issue_error', { e: String(e), body: req.body })
    return res.status(500).json({ success: false })
  }
})

app.post('/validateKey', validateLimiter, async (req, res) => {
  try {
    const { key, userId } = req.body
    if (!key) return res.status(400).json({ valid: false })
    const hashed = hashVal(key)
    const entry = await getKeyByField('encKey', undefined) || await getKeyByField('userId', userId) || await getKeyByField('keyHash', hashed) || await getKeyByField('key', key) || await getKeyByField('tokenHash', hashVal(req.body.token||''))
    const decoy = await db.collection('decoys').doc(hashVal(key)).get()
    if (decoy.exists) {
      await addBan(req.ip, userId, { reason: 'decoy_used' })
      await thriftDelay(200)
      return res.json({ valid: false })
    }
    const e = entry || await getKeyByField('userId', userId)
    if (!e) return res.status(404).json({ valid: false })
    if (e.revoked) return res.status(403).json({ valid: false })
    let gotPlain
    try {
      gotPlain = aesDecrypt(e.encKey, e.secret)
    } catch (err) {
      await sendAlert('decrypt_fail', { id: e.id })
      return res.status(401).json({ valid: false })
    }
    if (gotPlain !== key) {
      await addBan(req.ip, e.userId, { reason: 'key_mismatch' })
      return res.status(401).json({ valid: false })
    }
    const token = e.token
    try {
      verifyJwt(token, JWT_SECRET)
    } catch (err) {
      await addBan(req.ip, e.userId, { reason: 'token_invalid' })
      return res.status(401).json({ valid: false })
    }
    const tHash = hashVal(token)
    if (await seenReplay(tHash)) {
      await addBan(req.ip, e.userId, { reason: 'replay' })
      return res.status(403).json({ valid: false })
    }
    await recordReplay(tHash, 15 * 60 * 1000)
    const fp = fingerprint(req)
    const dev = deviceId(req)
    if (fp !== e.fingerprint) {
      await addBan(req.ip, e.userId, { reason: 'fp_mismatch' })
      return res.status(403).json({ valid: false })
    }
    if (dev !== e.deviceId) {
      await addBan(req.ip, e.userId, { reason: 'device_mismatch' })
      return res.status(403).json({ valid: false })
    }
    if (Date.now() > e.issuedAt + e.expiresInDays * 24 * 60 * 60 * 1000) {
      await db.collection('keys').doc(e.id).update({ 'meta.expired': true })
      return res.status(410).json({ valid: false })
    }
    await db.collection('keys').doc(e.id).update({ 'meta.usage': admin.firestore.FieldValue.increment(1), lastValidated: admin.firestore.FieldValue.serverTimestamp() })
    await thriftDelay()
    return res.json({ valid: true, meta: e.meta || {} })
  } catch (err) {
    await sendAlert('validate_error', { e: String(err) })
    return res.status(500).json({ valid: false })
  }
})

app.post('/revokeKey', async (req, res) => {
  try {
    const { token, adminToken } = req.body
    if (!token) return res.status(400).json({ success: false })
    const id = (await db.collection('keys').where('token', '==', token).limit(1).get()).docs[0]
    if (!id) return res.status(404).json({ success: false })
    await db.collection('keys').doc(id.id).update({ revoked: true, revokedAt: Date.now() })
    await revokeKeyPropagation(id.id, { revokedBy: adminToken === ADMIN_TOKEN ? 'admin' : 'user' })
    await sendAlert('key_revoked_manual', { id: id.id })
    return res.json({ success: true })
  } catch (err) {
    await sendAlert('revoke_error', { e: String(err) })
    return res.status(500).json({ success: false })
  }
})

app.post('/refreshKey', async (req, res) => {
  try {
    const { userId } = req.body
    if (!userId) return res.status(400).json({ success: false })
    const e = await getKeyByField('userId', userId)
    if (!e) return res.status(404).json({ success: false })
    if (Date.now() <= e.issuedAt + e.expiresInDays * 24 * 60 * 60 * 1000) return res.status(400).json({ success: false })
    const ip = req.ip
    const fp = fingerprint(req)
    const dev = deviceId(req)
    if (hashVal(ip) !== e.ipHash || fp !== e.fingerprint || dev !== e.deviceId) {
      await addBan(ip, userId, { reason: 'refresh_mismatch' })
      return res.status(403).json({ success: false })
    }
    const newPlain = randChars(48)
    const newSecret = crypto.createHmac('sha256', JWT_SECRET).update(String(Date.now()) + randChars(8)).digest('hex')
    const newEnc = aesEncrypt(newPlain, newSecret)
    const rotationSecrets = deriveRotationSecrets(JWT_SECRET)
    const newToken = jwt.sign({ k: hashVal(newPlain), uid: userId, ip: e.ipHash, fp, dev, s: Date.now() }, rotationSecrets[0], { algorithm: 'HS256', expiresIn: `${e.expiresInDays}d` })
    await db.collection('keys').doc(e.id).update({ encKey: newEnc, secret: newSecret, token: newToken, issuedAt: Date.now(), 'meta.renewed': true })
    await sendAlert('key_refreshed', { userId })
    return res.json({ success: true, key: newPlain })
  } catch (err) {
    await sendAlert('refresh_error', { e: String(err) })
    return res.status(500).json({ success: false })
  }
})

app.get('/keys', async (req, res) => {
  try {
    const auth = req.headers.authorization?.split('Bearer ')[1]
    if (!auth) return res.status(401).json([])
    try {
      const decoded = await admin.auth().verifyIdToken(auth)
      if (!decoded.admin) return res.status(403).json([])
    } catch (e) { return res.status(401).json([]) }
    const snap = await db.collection('keys').orderBy('createdAt', 'desc').limit(200).get()
    const rows = snap.docs.map(d => ({ id: d.id, ...d.data() }))
    return res.json(rows)
  } catch (err) {
    await sendAlert('list_keys_error', { e: String(err) })
    return res.status(500).json([])
  }
})

app.get('/get-key', async (req, res) => {
  try {
    const userId = req.query.userId
    if (!userId) return res.status(400).json({ hasKey: false })
    const e = await getKeyByField('userId', userId)
    if (!e) return res.status(404).json({ hasKey: false })
    if (Date.now() > e.issuedAt + e.expiresInDays * 24 * 60 * 60 * 1000) {
      await db.collection('keys').doc(e.id).update({ 'meta.expired': true })
      return res.status(410).json({ hasKey: false })
    }
    let plain
    try { plain = aesDecrypt(e.encKey, e.secret) } catch (err) { return res.status(500).json({ hasKey: false }) }
    return res.json({ hasKey: true, key: plain, expiresAt: e.issuedAt + e.expiresInDays * 24 * 60 * 60 * 1000 })
  } catch (err) {
    await sendAlert('get_key_err', { e: String(err) })
    return res.status(500).json({ hasKey: false })
  }
})




app.post('/admin/cleanup', async (req, res) => {
  try {
    const token = req.headers['x-admin-token'] || req.body?.adminToken
    if (token !== ADMIN_TOKEN) return res.status(403).json({ ok: false })
    const now = Date.now()
    const bans = await db.collection('blacklist').get()
    const batch = db.batch()
    bans.docs.forEach(d => {
      const data = d.data()
      if (data.expiresAt && now > data.expiresAt + CLEANUP_RETENTION_MS) batch.delete(d.ref)
    })
    await batch.commit()
    await sendAlert('admin_cleanup', { by: token ? 'admin' : 'unknown', at: now })
    return res.json({ ok: true })
  } catch (e) {
    await sendAlert('admin_cleanup_err', { e: String(e) })
    return res.status(500).json({ ok: false })
  }
})

app.post('/admin/update-vpn-list', async (req, res) => {
  try {
    const token = req.headers['x-admin-token'] || req.body?.adminToken
    if (token !== ADMIN_TOKEN) return res.status(403).json({ ok: false })
    await updateVpnList()
    return res.json({ ok: true })
  } catch (e) {
    await sendAlert('vpn_update_err', { e: String(e) })
    return res.status(500).json({ ok: false })
  }
})

app.get('/admin/stats', async (req, res) => {
  try {
    const token = req.headers['x-admin-token'] || req.query?.adminToken
    if (token !== ADMIN_TOKEN) return res.status(403).json({ ok: false })
    const bans = await db.collection('blacklist').where('banned', '==', true).get()
    const keys = await db.collection('keys').get()
    const alerts = await db.collection('alerts').orderBy('ts', 'desc').limit(50).get()
    return res.json({ activeBans: bans.size, totalKeys: keys.size, recentAlerts: alerts.docs.map(d => d.data()) })
  } catch (e) {
    await sendAlert('admin_stats_err', { e: String(e) })
    return res.status(500).json({ ok: false })
  }
})

async function autoUnbanTask() {
  try {
    const now = Date.now()
    const snap = await db.collection('blacklist').where('expiresAt', '<=', now).get()
    const batch = db.batch()
    snap.docs.forEach(doc => {
      batch.update(doc.ref, { banned: false, unbannedAt: now })
    })
    await batch.commit()
  } catch (e) {}
}

setInterval(autoUnbanTask, AUTO_UNBAN_INTERVAL_MS)
setInterval(updateVpnList, 60 * 60 * 1000)
generateHoneyTokens().catch(()=>{})

app.listen(process.env.PORT || 3000)

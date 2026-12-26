const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const jwt = require('jsonwebtoken');
const app = require('../server');
const initDatabase = require('../src/config/initDatabase');
const pool = require('../src/config/database');
const { JWT_SECRET } = require('../src/config/jwt');
const Complaint = require('../src/models/Complaint');
const User = require('../src/models/User');

let server;
let baseUrl;
let complaint;
const users = [];
const PII_FIELDS = ['phone', 'email', 'user_id', 'name', 'reporter_name', 'want_updates'];

before(async () => {
    await initDatabase();
    for (const role of ['citizen', 'admin']) {
        const user = await User.create({
            name: 'Sensitive User',
            email: `pii-${role}-${randomUUID()}@example.test`,
            passwordHash: 'unused-fixture',
            role
        });
        users.push({ ...user, token: jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { algorithm: 'HS256' }) });
    }
    complaint = await Complaint.create({
        name: 'Sensitive User',
        phone: '9876543210',
        email: 'secret@example.com',
        area: 'PII Test Area',
        city: 'PII Test City',
        issueType: 'Pothole',
        description: 'PII regression test complaint',
        severity: 'medium',
        latitude: 13.0827,
        longitude: 80.2707
    }, users[0].id);

    server = app.listen(0, '127.0.0.1');
    await new Promise((resolve, reject) => {
        server.once('listening', resolve);
        server.once('error', reject);
    });
    baseUrl = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
    if (server) {
        server.closeAllConnections();
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
    if (complaint) await pool.query('DELETE FROM complaints WHERE id = $1', [complaint.id]);
    for (const user of users) await pool.query('DELETE FROM users WHERE id = $1', [user.id]);
});

const assertPublic = (record) => {
    assert.ok(record, 'Fixture should appear in public response');
    assert.equal(record.complaint_id, complaint.complaint_id);
    assert.equal(record.issue_type, 'Pothole');
    assert.equal(record.city, 'PII Test City');
    assert.ok(record.status);
    for (const field of PII_FIELDS) {
        assert.equal(Object.hasOwn(record, field), false, `Public response must not include ${field}`);
    }
};

describe('Public complaint endpoints strip PII (#53)', () => {
    test('GET /complaints returns the public fixture without PII', async () => {
        const res = await fetch(`${baseUrl}/complaints`);
        assert.equal(res.status, 200);
        const body = await res.json();
        assert.equal(body.success, true);
        for (const record of body.data) {
            for (const field of PII_FIELDS) assert.equal(Object.hasOwn(record, field), false);
        }
        assertPublic(body.data.find(c => c.id === complaint.id));
    });

    test('GET /complaints/:id returns the fixture without PII', async () => {
        for (const id of [complaint.id, complaint.complaint_id]) {
            const res = await fetch(`${baseUrl}/complaints/${id}`);
            assert.equal(res.status, 200);
            assertPublic((await res.json()).data);
        }
    });

    test('GET /complaints/nearby returns nearby fixtures without PII', async () => {
        const res = await fetch(`${baseUrl}/complaints/nearby?lat=13.0827&lng=80.2707&radiusKm=1`);
        assert.equal(res.status, 200);
        const body = await res.json();
        for (const record of body.data) {
            for (const field of PII_FIELDS) assert.equal(Object.hasOwn(record, field), false);
        }
        assertPublic(body.data.find(c => c.id === complaint.id));
    });
});

describe('Admin complaint routes authorize stored roles (#25, #50)', () => {
    const headers = (user) => user ? { Authorization: `Bearer ${user.token}` } : {};

    test('anonymous and citizen requests cannot access admin lists or grouped duplicates', async () => {
        for (const route of ['admin', 'grouped-duplicates']) {
            assert.equal((await fetch(`${baseUrl}/complaints/${route}`)).status, 401);
            assert.equal((await fetch(`${baseUrl}/complaints/${route}`, { headers: headers(users[0]) })).status, 403);
        }
    });

    test('admin list preserves private fields needed by the dashboard', async () => {
        const res = await fetch(`${baseUrl}/complaints/admin?department=Roads%20Department`, { headers: headers(users[1]) });
        assert.equal(res.status, 200);
        const body = await res.json();
        const record = body.data.find(c => c.id === complaint.id);
        assert.ok(record);
        assert.equal(record.phone, complaint.phone);
        assert.equal(record.email, complaint.email);
        assert.equal(record.user_id, users[0].id);
        assert.equal((await fetch(`${baseUrl}/complaints/grouped-duplicates`, { headers: headers(users[1]) })).status, 200);
    });

    test('both assignment routes reject unauthorized users and allow admin changes', async () => {
        for (const route of ['assign', 'complaints/assign']) {
            const assign = user => fetch(`${baseUrl}/${route}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...headers(user) },
                body: JSON.stringify({ complaintId: complaint.complaint_id, department: 'Water Department' })
            });
            assert.equal((await assign()).status, 401);
            assert.equal((await assign(users[0])).status, 403);
            assert.equal((await assign(users[1])).status, 200);
            assert.equal((await Complaint.findById(complaint.id)).department, 'Water Department');
        }
    });
});

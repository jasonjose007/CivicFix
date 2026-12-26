const { test, describe, before, after } = require('node:test');
const assert = require('node:assert');
const express = require('express');
const { randomUUID } = require('node:crypto');
const initDatabase = require('../src/config/initDatabase');
const pool = require('../src/config/database');

const authRoutes = require('../src/routes/auth');
const { errorHandler } = require('../src/middleware/errorHandler');

const createApp = () => {
    const app = express();
    app.use(express.json());
    app.use('/api/auth', authRoutes);
    app.use(errorHandler);
    return app;
};

describe('Auth flow: real auth works after mock removal (#51)', () => {
    let server;
    let baseUrl;
    const fixtureEmails = [];
    const uniqueEmail = (tag) => {
        const email = `${tag}-${randomUUID()}@example.test`;
        fixtureEmails.push(email);
        return email;
    };

    before(async () => {
        await initDatabase();
        const app = createApp();
        await new Promise((resolve) => {
            server = app.listen(0, () => {
                const port = server.address().port;
                baseUrl = `http://127.0.0.1:${port}/api/auth`;
                resolve();
            });
        });
    });

    after(async () => {
        if (server) {
            server.closeAllConnections();
            await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        }
        for (const email of fixtureEmails) {
            await pool.query('DELETE FROM users WHERE email = $1', [email]);
        }
    });

    test('signup with valid data returns 201 with token and user', async () => {
        const email = uniqueEmail('test');
        const res = await fetch(`${baseUrl}/signup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Test User', email, password: 'password123' })
        });
        const data = await res.json();
        assert.strictEqual(res.status, 201);
        assert.strictEqual(data.success, true);
        assert.ok(data.data.token, 'should return a JWT token');
        assert.strictEqual(data.data.user.email, email);
        assert.strictEqual(data.data.user.role, 'citizen');
    });

    test('signup with duplicate email returns 409', async () => {
        const email = uniqueEmail('dup');
        await fetch(`${baseUrl}/signup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'First', email, password: 'password123' })
        });
        const res = await fetch(`${baseUrl}/signup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Second', email, password: 'password456' })
        });
        const data = await res.json();
        assert.strictEqual(res.status, 409);
        assert.strictEqual(data.success, false);
    });

    test('login with valid credentials returns token and user', async () => {
        const email = uniqueEmail('login');
        await fetch(`${baseUrl}/signup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Login Test', email, password: 'password123' })
        });
        const res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password: 'password123' })
        });
        const data = await res.json();
        assert.strictEqual(res.status, 200);
        assert.strictEqual(data.success, true);
        assert.ok(data.data.token);
        assert.strictEqual(data.data.user.email, email);
        assert.strictEqual(data.data.user.role, 'citizen');
    });

    test('designated admin signup, login and me preserve the stored admin role', async () => {
        const email = uniqueEmail('configured-admin');
        const name = 'Configured Admin';
        const password = 'admin-fixture-password';
        const keys = ['admin_name', 'admin_email', 'admin_pass'];
        const previous = Object.fromEntries(keys.map(key => [key, process.env[key]]));
        Object.assign(process.env, { admin_name: name, admin_email: email, admin_pass: password });
        try {
            const signup = await fetch(`${baseUrl}/signup`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, email, password })
            });
            assert.strictEqual(signup.status, 201);
            const signupData = await signup.json();
            assert.strictEqual(signupData.data.user.role, 'admin');

            const login = await fetch(`${baseUrl}/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, password })
            });
            assert.strictEqual(login.status, 200);
            const loginData = await login.json();
            assert.strictEqual(loginData.data.user.role, 'admin');

            const me = await fetch(`${baseUrl}/me`, {
                headers: { Authorization: `Bearer ${loginData.data.token}` }
            });
            assert.strictEqual(me.status, 200);
            assert.strictEqual((await me.json()).data.user.role, 'admin');
        } finally {
            for (const key of keys) {
                if (previous[key] === undefined) delete process.env[key];
                else process.env[key] = previous[key];
            }
        }
    });

    test('login with wrong password returns 401', async () => {
        const email = uniqueEmail('wrongpw');
        await fetch(`${baseUrl}/signup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'WrongPW', email, password: 'correctpass' })
        });
        const res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password: 'wrongpass' })
        });
        const data = await res.json();
        assert.strictEqual(res.status, 401);
        assert.strictEqual(data.success, false);
        assert.strictEqual(data.error.message, 'Invalid credentials');
    });

    test('login with non-existent email returns 401', async () => {
        const res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'nobody@nowhere.com', password: 'pass123' })
        });
        const data = await res.json();
        assert.strictEqual(res.status, 401);
        assert.strictEqual(data.success, false);
    });

    test('/auth/me with valid token returns user data', async () => {
        const email = uniqueEmail('me');
        const signupRes = await fetch(`${baseUrl}/signup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Me Test', email, password: 'password123' })
        });
        const signupData = await signupRes.json();
        const token = signupData.data.token;

        const res = await fetch(`${baseUrl}/me`, {
            headers: { Authorization: `Bearer ${token}` }
        });
        const data = await res.json();
        assert.strictEqual(res.status, 200);
        assert.strictEqual(data.success, true);
        assert.strictEqual(data.data.user.email, email);
    });

    test('/auth/me with invalid token returns 401', async () => {
        const res = await fetch(`${baseUrl}/me`, {
            headers: { Authorization: 'Bearer invalid-token-here' }
        });
        assert.ok(res.status === 401 || res.status === 403);
    });

    test('/auth/me without token returns 401', async () => {
        const res = await fetch(`${baseUrl}/me`);
        assert.ok(res.status === 401 || res.status === 403);
    });
});

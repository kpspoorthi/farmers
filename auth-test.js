const fetch = globalThis.fetch;

(async () => {
  try {
    const health = await fetch('http://localhost:3000/api/health');
    console.log('health', health.status, await health.json());

    const registerRes = await fetch('http://localhost:3000/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Test Farmer',
        email: 'testfarmer@example.com',
        password: 'testpass',
        phone: '+1234567890',
        role: 'farmer',
        location: 'Testville'
      }),
    });
    console.log('register', registerRes.status, await registerRes.text());

    const loginRes = await fetch('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'testfarmer@example.com', password: 'testpass' }),
    });
    console.log('login', loginRes.status, await loginRes.text());
  } catch (err) {
    console.error('error', err);
  }
})();

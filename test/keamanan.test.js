// Test regresi keamanan (pertemuan 14): menjaga agar perbaikan keamanan pertemuan 12
// tidak hilang lagi. Dipetakan ke OWASP Top 10:2025 seperti pada security/cek-keamanan.js.
// Dibuat sendiri karena ZIP resmi praktik-p14 tidak tersedia; aplikasi memakai basis praktik-p11.
const { createApp } = require('../src/app');
const { createRepo } = require('../src/repo');
const { createKrsService } = require('../src/krsService');

describe('regresi keamanan (perbaikan pertemuan 12)', () => {
  let server, base;
  beforeAll((done) => {
    server = createApp(createKrsService(createRepo())).listen(0, () => {
      base = `http://localhost:${server.address().port}`;
      done();
    });
  });
  afterAll((done) => {
    server.closeAllConnections();
    server.close(done);
  });

  const post = (body) => fetch(`${base}/krs`, { method: 'POST', body });

  test('A02: halaman /app mengirim header keamanan dan tidak membocorkan teknologi', async () => {
    const res = await fetch(`${base}/app`);
    expect(res.status).toBe(200);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('x-powered-by')).toBeNull();
  });

  test('A05: input berisi skrip tidak dipantulkan ke respons', async () => {
    const muatan = '<script>alert(1)</script>';
    const res = await post(JSON.stringify({ nim: '221011400001', kodeMk: muatan }));
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain(muatan);
  });

  test('A10: JSON rusak dijawab 400 tanpa membocorkan stack trace', async () => {
    const res = await post('{"nim": ');
    const teks = await res.text();
    expect(res.status).toBe(400);
    expect(JSON.parse(teks)).toEqual({ error: 'Body harus JSON' });
    expect(teks).not.toMatch(/at .*\.js/);
  });

  test('A10: body lebih dari 100 KB ditolak 413 dan data KRS tidak berubah', async () => {
    const besar = JSON.stringify({ nim: 'X'.repeat(200 * 1024), kodeMk: 'TI701' });
    const res = await post(besar);
    expect(res.status).toBe(413);
    const krs = await (await fetch(`${base}/krs/221011400002`)).json();
    expect(krs.totalSks).toBe(21);
  });
});

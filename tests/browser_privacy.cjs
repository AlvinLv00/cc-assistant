// Run with node tests/browser_privacy.cjs. Real external requests are never made.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const html = fs.readFileSync(path.join(__dirname, '..', 'browser-check.html'), 'utf8');
const script = html.split('<script nonce="__NONCE__">')[1].split('</script>')[0];

async function simulate(state) {
  const requests = [];
  const node = {addEventListener() {}};
  const context = {
    document: {querySelector: () => node, getElementById: () => node},
    navigator: {userAgent: 'fixture'}, screen: {}, devicePixelRatio: 1,
    AbortSignal, setTimeout, clearTimeout,
    window: {RTCPeerConnection: true},
    RTCPeerConnection: class {
      constructor() {
        requests.push('STUN');
        throw new Error('Test does not connect');
      }
    },
    async fetch(url, options) {
      requests.push(url);
      if (url === 'ready' && state === 'expired') throw new Error('closed session');
      if (url.startsWith('https:')) {
        assert.equal(options.credentials, 'omit');
        assert.equal(options.redirect, 'error');
      }
      const sample = {
        ready: state === 'ready', hosts: ['h.t.dnsleak.dev'], id: 'fixture',
        '浏览器公网 IP': [], 'DNS 实测': [], 'WebRTC 实测': []
      };
      return {ok: true, json: async () => url === 'dns-result' ? [{}] : sample};
    }
  };
  await vm.runInNewContext(script, context);
  assert.equal(requests[0], 'ready');
  assert.equal(requests.filter(url => url.startsWith('https:')).length, state === 'ready' ? 3 : 0);
  assert.equal(requests.includes('STUN'), state === 'ready');
  assert.equal(requests.includes('dns-start'), state === 'ready');
  assert.equal(requests.includes('result'), state !== 'expired');
  console.log(state, 'passed');
}

Promise.all(['expired', 'offline', 'ready'].map(simulate)).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

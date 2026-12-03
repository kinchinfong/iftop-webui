// Run with Playwright's page.evaluate after loading the dashboard.
async function testNoticeReset() {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
  const waitFor = async predicate => {
    const deadline = performance.now() + 4500;
    while (!predicate()) {
      assert(performance.now() < deadline, 'Warning reset timed out');
      await frame();
    }
  };
  const originalFetch = window.fetch;
  let drops = 1279462, error = '', sequence = 0, failReset = false, holdPoll = false, releasePoll;
  const snapshot = () => ({
    started:1, sequence:++sequence, history_start:0, reset:true, interval:1, window:300, client_limit_hits:0,
    interfaces:[{id:'br-main', name:'br-main', status:'up', clients_supported:true, drops, error,
      up:1000, down:2000, peak_up:1000, peak_down:2000, history:[[1000,2000]]}], clients:[]
  });
  window.fetch = async (url, options = {}) => {
    if (url === '/api/drops/reset') {
      assert(options.method === 'POST', 'Reset must use POST');
      assert(options.headers['X-Requested-With'] === 'iftop-webui', 'Reset requires its request header');
      if (failReset) return {ok:false, status:500};
      drops = 0;
    }
    const data = snapshot();
    if (holdPoll && url.startsWith('/api/stats')) {
      holdPoll = false;
      await new Promise(resolve => { releasePoll = resolve; });
    }
    return {ok:true, json:async () => data};
  };
  try {
    const notice = document.getElementById('notice');
    await waitFor(() => notice.textContent.includes('1,279,462'));
    const close = document.getElementById('notice-close');
    assert(close && !close.hidden, 'Drop warning needs a visible close button');
    holdPoll = true;
    await waitFor(() => releasePoll);
    close.click();
    assert(close.disabled, 'Reset must disable the button while pending');
    await waitFor(() => notice.hidden && !close.disabled);
    releasePoll();
    await frame(); await frame();
    assert(notice.hidden, 'A stale poll restored the cleared warning');

    drops = 4; failReset = true;
    await waitFor(() => !notice.hidden && notice.textContent.includes('Dropped 4'));
    close.click();
    await waitFor(() => !close.disabled);
    assert(!notice.hidden && notice.textContent.includes('Dropped 4'), 'Failed reset must retain the warning');
    assert(notice.textContent.includes('Could not clear'), 'Failed reset needs visible feedback');

    failReset = false; error = 'capture interrupted; retrying';
    await waitFor(() => notice.textContent.includes(error));
    close.click();
    await waitFor(() => !close.disabled && close.hidden);
    assert(!notice.hidden && notice.textContent.includes(error), 'Reset must preserve other warnings');
    assert(!notice.textContent.includes('Dropped'), 'Successful reset must clear the drop warning');

    drops = 7;
    await waitFor(() => !close.hidden && notice.textContent.includes('Dropped 7'));
    return 'notice: clear, stale poll, failure, other warnings and new drops passed';
  } finally {
    releasePoll?.();
    window.fetch = originalFetch;
  }
}

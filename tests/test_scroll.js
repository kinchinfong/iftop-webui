// Run with Playwright's page.evaluate after loading the dashboard.
async function testScrollPosition() {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
  const waitFor = async predicate => {
    const deadline = performance.now() + 4500;
    while (!predicate()) {
      assert(performance.now() < deadline, 'Dashboard refresh timed out');
      await frame();
    }
  };
  const originalFetch = window.fetch;
  const originalScroll = window.scrollY;
  let requests = 0;
  window.fetch = async () => {
    const sequence = ++requests;
    const rates = {up:sequence * 1000, down:2000, peak_up:100000, peak_down:100000, history:[[1000,2000]]};
    return {ok:true, json:async () => ({
      started:1, sequence, history_start:sequence - 1, reset:true, interval:1, window:300, client_limit_hits:0,
      interfaces:[{id:'br-main', name:'br-main', status:'up', clients_supported:true, drops:0, error:'', ...rates}],
      clients:Array.from({length:48}, (_, index) => ({
        id:`client-${index}`, name:`client-${String(index + 1).padStart(2, '0')}`,
        mac:'02:00:00:00:00:02', interfaces:['br-main'], addresses:[`192.168.1.${index + 2}`], ...rates
      }))
    })};
  };
  let observer;
  try {
    await waitFor(() => document.querySelectorAll('#clients-body tr').length === 48);
    const body = document.getElementById('clients-body');
    const container = body.closest('.table-scroll');
    const firstRow = body.firstElementChild;
    container.scrollLeft = 240;
    window.scrollTo(0, 1400);
    const before = {top:window.scrollY, left:container.scrollLeft};
    assert(before.top > 1000, 'Test page did not scroll into the client table');
    let movedRows = 0;
    observer = new MutationObserver(records => {
      for (const record of records) movedRows += record.removedNodes.length;
    });
    observer.observe(body, {childList:true});
    const firstRequest = requests;
    await waitFor(() => requests >= firstRequest + 2);
    await frame(); await frame();
    const after = {top:window.scrollY, left:container.scrollLeft};
    assert(after.top === before.top && after.left === before.left,
      `Refresh changed scroll position: ${JSON.stringify(before)} -> ${JSON.stringify(after)} (${movedRows} moved rows)`);
    assert(movedRows === 0, `Refresh moved ${movedRows} unchanged rows`);
    assert(body.firstElementChild === firstRow, 'Refresh replaced an existing client row');
    return {before, after, movedRows};
  } finally {
    observer?.disconnect();
    window.fetch = originalFetch;
    window.scrollTo(0, originalScroll);
  }
}

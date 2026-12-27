// Dioxus applies page updates in requestAnimationFrame. A minimised window gets no frames,
// so the app would stop, and live tail and alerts with it. This applies them without a frame
// when the page is hidden.
(() => {
  const ui = window.interpreter;
  if (!ui || ui.backgroundUpdates || !ui.enqueueBytes || !ui.flushQueuedBytes || !ui.markEditsFinished) return;
  ui.backgroundUpdates = true;

  let waiting = 0;
  const apply = () => {
    if (!waiting) return;
    const batches = waiting;
    waiting = 0;
    ui.flushQueuedBytes();
    // The app waits for one answer per batch.
    for (let i = 0; i < batches; i++) ui.markEditsFinished();
  };

  ui.rafEdits = (bytes) => {
    ui.enqueueBytes(bytes);
    waiting++;
    if (document.hidden) return apply();
    requestAnimationFrame(apply);
    // A covered window can lose its frames without being reported as hidden.
    setTimeout(apply, 500);
  };
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) apply();
  });
})();

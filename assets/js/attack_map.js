// Pan, zoom and box dragging for the attack map. Rust owns the layout, this owns the view.
(function () {
  if (window.attackMap) return;

  const view = { x: 0, y: 0, k: 1 };
  let moved = {};
  let shape = null;
  let drag = null;
  let dragged = false;
  // Once the user moves the view, a resize must not undo it.
  let touched = false;

  const svg = () => document.getElementById('attack-map');
  const layer = () => document.getElementById('attack-map-view');
  const inMap = (e) => e.target.closest && e.target.closest('#attack-map');

  function apply() {
    const g = layer();
    if (g) g.setAttribute('transform', `translate(${view.x} ${view.y}) scale(${view.k})`);
  }

  function place(box) {
    const [dx, dy] = moved[box.dataset.box] || [0, 0];
    const x = +box.dataset.x + dx;
    const y = +box.dataset.y + dy;
    box.setAttribute('transform', `translate(${x} ${y})`);
    const body = box.querySelector('.amap-body');
    return { x, y, w: +body.getAttribute('width'), h: +body.getAttribute('height') };
  }

  // Put moved boxes back after a render and redraw their links.
  function redraw() {
    const g = layer();
    if (!g) return;
    const at = {};
    g.querySelectorAll('.amap-box').forEach((box) => { at[box.dataset.box] = place(box); });
    g.querySelectorAll('.amap-link').forEach((link) => {
      const a = at[link.dataset.from];
      const b = at[link.dataset.to];
      if (!a || !b) return;
      const x1 = a.x + a.w, y1 = a.y + a.h / 2;
      const x2 = b.x - 7, y2 = b.y + b.h / 2;
      const bend = Math.max((x2 - x1) / 2, 30);
      link.setAttribute('d', `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`);
    });
  }

  function fit() {
    const g = layer();
    if (!g) return;
    const size = svg().getBoundingClientRect();
    const box = g.getBBox();
    if (!size.width || !box.width) return;
    touched = false;
    const pad = 20;
    view.k = Math.min((size.width - pad * 2) / box.width, (size.height - pad * 2) / box.height, 1.15);
    view.x = (size.width - box.width * view.k) / 2 - box.x * view.k;
    view.y = (size.height - box.height * view.k) / 2 - box.y * view.k;
    apply();
  }

  function zoom(factor, cx, cy) {
    const next = Math.min(Math.max(view.k * factor, 0.2), 3);
    view.x = cx - (cx - view.x) * (next / view.k);
    view.y = cy - (cy - view.y) * (next / view.k);
    view.k = next;
    touched = true;
    apply();
  }

  // Slide the map so the box is not under the side panel.
  function reveal(id) {
    const box = layer() && layer().querySelector(`.amap-box[data-box="${CSS.escape(id)}"]`);
    if (!box) return;
    const panel = document.querySelector('.map-panel');
    const size = svg().getBoundingClientRect();
    const room = size.width - (panel ? panel.offsetWidth : 0);
    const r = box.getBoundingClientRect();
    const pad = 24;
    if (room < r.width + pad) return;
    // Leave space for the next column when there is some.
    const ahead = Math.min(r.width * 0.6, room - r.width - pad);
    const over = r.right + pad + ahead - (size.left + room);
    const under = size.left + pad - r.left;
    if (r.right + pad > size.left + room) view.x -= over;
    else if (under > 0) view.x += under;
    const low = r.bottom + pad - size.bottom;
    const high = size.top + pad - r.top;
    if (low > 0) view.y -= low;
    else if (high > 0) view.y += high;
    apply();
  }

  window.attackMap = {
    reveal,
    sync(next) {
      redraw();
      if (next !== shape) {
        shape = next;
        fit();
      } else {
        apply();
      }
    },
    fit() { moved = {}; redraw(); fit(); },
    zoom(factor) {
      const size = svg() && svg().getBoundingClientRect();
      if (size) zoom(factor, size.width / 2, size.height / 2);
    },
  };

  window.addEventListener('resize', () => { if (!touched) fit(); });

  document.addEventListener('wheel', (e) => {
    if (!inMap(e)) return;
    e.preventDefault();
    const size = svg().getBoundingClientRect();
    zoom(Math.exp(-e.deltaY * 0.0015), e.clientX - size.left, e.clientY - size.top);
  }, { passive: false });

  document.addEventListener('pointerdown', (e) => {
    if (e.button !== 0 || !inMap(e)) return;
    const box = e.target.closest('.amap-box');
    const start = box ? moved[box.dataset.box] || [0, 0] : [view.x, view.y];
    drag = { box, start, x: e.clientX, y: e.clientY };
    dragged = false;
  });

  document.addEventListener('pointermove', (e) => {
    if (!drag) return;
    if (!svg() || e.buttons === 0) { drag = null; return; }
    const dx = e.clientX - drag.x;
    const dy = e.clientY - drag.y;
    if (!dragged && Math.hypot(dx, dy) < 4) return;
    dragged = true;
    svg().classList.add('dragging');
    if (drag.box) {
      moved[drag.box.dataset.box] = [drag.start[0] + dx / view.k, drag.start[1] + dy / view.k];
      redraw();
    } else {
      touched = true;
      view.x = drag.start[0] + dx;
      view.y = drag.start[1] + dy;
      apply();
    }
  });

  document.addEventListener('pointerup', () => {
    drag = null;
    if (svg()) svg().classList.remove('dragging');
  });

  // The click that ends a drag must not open the box.
  document.addEventListener('click', (e) => {
    if (dragged && inMap(e)) {
      e.stopPropagation();
      e.preventDefault();
    }
    dragged = false;
  }, true);
})();

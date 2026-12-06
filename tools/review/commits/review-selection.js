(function () {
  if (parent === window) return;
  const path = location.pathname.split('/').slice(3).join('/');
  const page = decodeURIComponent(!path || path.endsWith('/') ? path + 'index.html' : path);
  const blocks = 'pre,p,li,dt,dd,td,th,h1,h2,h3,h4,h5,h6,blockquote';
  let canComment = false;
  let pickedRange = null;
  let activeThread = null;
  let markers = [];
  let layoutQueued = false;

  const styles = document.createElement('style');
  styles.textContent = `
    ::highlight(bpfilter-review) { background-color: #e4ad4477; }
    #bpfilter-review-comment {
      position: fixed; z-index: 2147483647; margin: 0; padding: 4px 8px;
      border: 0; border-radius: 6px; background: #3156be; color: white;
      font: 600 13px/1.5 system-ui, sans-serif; cursor: pointer;
      box-shadow: 0 1px 5px #0005;
    }
    #bpfilter-review-comment:focus-visible { outline: 2px solid #618aff; outline-offset: 2px; }
    #bpfilter-review-markers {
      position: fixed; inset: 0; z-index: 2147483646; pointer-events: none;
      --marker-bg: #3156be; --marker-fg: white;
    }
    #bpfilter-review-markers button {
      position: absolute; width: 24px; height: 24px; margin: 0; padding: 0;
      border: 0; border-radius: 6px; background: var(--marker-bg); color: var(--marker-fg);
      cursor: pointer; pointer-events: auto; box-shadow: 0 1px 5px #0005;
    }
    #bpfilter-review-markers button[hidden] { display: none; }
    #bpfilter-review-markers button:focus-visible { outline: 2px solid #618aff; outline-offset: 2px; }
    #bpfilter-review-markers button::before {
      content: ''; position: absolute; inset: 5px 5px 7px;
      border: 1.5px solid currentColor; border-radius: 3px;
    }
    #bpfilter-review-markers button::after {
      content: ''; position: absolute; left: 8px; bottom: 5px; width: 3px; height: 3px;
      transform: skewY(-32deg); background: var(--marker-bg);
      border-left: 1.5px solid currentColor; border-bottom: 1.5px solid currentColor;
    }
    @media (prefers-color-scheme: dark) {
      #bpfilter-review-comment { background: #7f9cff; color: #0b1022; }
      #bpfilter-review-markers { --marker-bg: #7f9cff; --marker-fg: #0b1022; }
    }
  `;
  document.head.append(styles);
  const addComment = document.createElement('button');
  addComment.id = 'bpfilter-review-comment';
  addComment.type = 'button';
  addComment.hidden = true;
  addComment.textContent = '+ Comment';
  addComment.setAttribute('aria-label', 'Comment on selected text');
  addComment.addEventListener('pointerdown', event => event.preventDefault());
  addComment.addEventListener('click', () => {
    sendComment(pickedRange);
    addComment.hidden = true;
  });
  document.body.append(addComment);
  const markerLayer = document.createElement('div');
  markerLayer.id = 'bpfilter-review-markers';
  markerLayer.setAttribute('role', 'group');
  markerLayer.setAttribute('aria-label', 'Review comment markers');
  document.body.append(markerLayer);

  function blockOf(node) {
    const element = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
    return element?.closest(blocks) || element;
  }

  function selector(block) {
    const parts = [];
    while (block && block !== document.body) {
      if (block.id) {
        parts.unshift('#' + CSS.escape(block.id));
        return parts.join(' > ');
      }
      const position = Array.from(block.parentElement.children).indexOf(block) + 1;
      parts.unshift(':nth-child(' + position + ')');
      block = block.parentElement;
    }
    return ['body', ...parts].join(' > ');
  }

  function offset(block, range) {
    const prefix = document.createRange();
    prefix.setStart(block, 0);
    prefix.setEnd(range.startContainer, range.startOffset);
    return prefix.toString().length;
  }

  function rangeAt(block, start, end) {
    const walker = document.createTreeWalker(block, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    let node;
    let cursor = 0;
    let started = false;
    while ((node = walker.nextNode())) {
      const next = cursor + node.length;
      if (!started && start <= next) {
        range.setStart(node, start - cursor);
        started = true;
      }
      if (started && end <= next) {
        range.setEnd(node, end - cursor);
        return range;
      }
      cursor = next;
    }
    return null;
  }

  function sendComment(range) {
    const text = range?.toString();
    if (!text?.trim() || !document.body.contains(range.startContainer)
        || !document.body.contains(range.endContainer)) {
      return;
    }
    let block = blockOf(range.startContainer);
    while (!block.contains(range.endContainer)) block = block.parentElement;
    const start = offset(block, range);
    const quote = text.slice(0, 4000);
    const line = block.tagName === 'PRE' ? block.textContent.slice(0, start).split('\n').length : null;
    parent.postMessage({type: 'review-comment', page, bounds: range.getBoundingClientRect().toJSON(), mark: {
      block: selector(block), start, end: start + quote.length, quote, line,
    }}, '*');
  }

  function selection(event) {
    if (event.target === addComment || markerLayer.contains(event.target)) return;
    const selected = getSelection();
    pickedRange = selected.rangeCount && !selected.isCollapsed ? selected.getRangeAt(0).cloneRange() : null;
    const rects = pickedRange?.getClientRects();
    const rect = rects?.[rects.length - 1];
    addComment.hidden = !canComment || !rect || !pickedRange.toString().trim();
    if (!addComment.hidden) {
      addComment.style.left = `${Math.max(4, Math.min(rect.right, innerWidth - addComment.offsetWidth - 8))}px`;
      addComment.style.top = `${Math.max(4, Math.min(rect.bottom + 5, innerHeight - addComment.offsetHeight - 8))}px`;
    }
  }

  document.addEventListener('pointerup', selection);
  document.addEventListener('keyup', selection);
  function viewportChanged() {
    addComment.hidden = true;
    queueMarkerLayout();
  }
  addEventListener('scroll', viewportChanged, true);
  addEventListener('resize', viewportChanged);
  new ResizeObserver(queueMarkerLayout).observe(document.body);
  document.addEventListener('click', event => {
    if (!canComment || !event.altKey || event.button !== 0
        || event.target === addComment || markerLayer.contains(event.target)) return;
    let caret;
    if (document.caretPositionFromPoint) {
      const point = document.caretPositionFromPoint(event.clientX, event.clientY);
      if (point) {
        caret = document.createRange();
        caret.setStart(point.offsetNode, point.offset);
        caret.collapse(true);
      }
    } else {
      caret = document.caretRangeFromPoint?.(event.clientX, event.clientY);
    }
    if (!caret || !document.body.contains(caret.startContainer)) return;
    event.preventDefault();

    const block = blockOf(caret.startContainer);
    const selected = getSelection();
    selected.removeAllRanges();
    if (block.tagName === 'PRE') {
      const position = offset(block, caret);
      const text = block.textContent;
      const start = position ? text.lastIndexOf('\n', position - 1) + 1 : 0;
      const next = text.indexOf('\n', position);
      const range = rangeAt(block, start, next < 0 ? text.length : next);
      if (range) selected.addRange(range);
    } else {
      selected.addRange(caret);
      selected.modify('move', 'backward', 'lineboundary');
      selected.modify('extend', 'forward', 'lineboundary');
    }
    sendComment(selected.rangeCount ? selected.getRangeAt(0) : null);
  });

  function anchorBlock(mark) {
    try { return document.querySelector(mark.block); }
    catch (error) { return null; }
  }

  function anchoredRange(mark, block) {
    if (!block || typeof mark.quote !== 'string' || !mark.quote) return null;
    const text = block.textContent;
    const start = text.slice(mark.start, mark.end) === mark.quote ? mark.start : text.indexOf(mark.quote);
    return start < 0 ? null : rangeAt(block, start, start + mark.quote.length);
  }

  function sendPosition(id, rect) {
    parent.postMessage({type: 'review-position', page, id, bounds: rect?.toJSON()}, '*');
  }

  function queueMarkerLayout() {
    if (layoutQueued || !markers.length) return;
    layoutQueued = true;
    requestAnimationFrame(() => {
      layoutQueued = false;
      const gap = 28;
      const maxLeft = Math.max(4, document.documentElement.clientWidth - gap);
      const maxTop = Math.max(4, innerHeight - gap);
      const placed = [];
      for (const {id, button, block, range} of markers) {
        const rects = range ? Array.from(range.getClientRects())
          : block ? [block.getBoundingClientRect()] : [];
        const rect = rects.find(r => r.width && r.height && r.bottom > 0 && r.top < innerHeight
          && r.right > 0 && r.left < innerWidth);
        button.hidden = !rect && !!block;
        if (button.hidden) {
          if (id === activeThread) sendPosition(id);
          continue;
        }
        const left = rect ? Math.max(4, Math.min(rect.right + 6, maxLeft)) : maxLeft;
        const anchorTop = rect ? Math.max(4, Math.min(rect.top, maxTop)) : 8;
        const fits = top => !placed.some(other => Math.abs(other.left - left) < gap
          && Math.abs(other.top - top) < gap);
        let top = anchorTop;
        for (let offset = gap; !fits(top) && offset < innerHeight; offset += gap) {
          if (anchorTop + offset <= maxTop) top = anchorTop + offset;
          if (!fits(top) && anchorTop - offset >= 4) top = anchorTop - offset;
        }
        placed.push({left, top});
        button.style.left = `${left}px`;
        button.style.top = `${top}px`;
        if (id === activeThread) sendPosition(id, button.getBoundingClientRect());
      }
    });
  }

  function renderMarkers(marks) {
    markers = [];
    const ranges = [];
    for (const mark of marks) {
      const block = anchorBlock(mark);
      const range = anchoredRange(mark, block);
      if (range) ranges.push(range);
      if (!mark.id) continue;
      const button = document.createElement('button');
      button.type = 'button';
      button.hidden = true;
      button.title = range ? 'Open comment' : 'Open comment with a changed location';
      button.setAttribute('aria-label', button.title);
      button.addEventListener('click', () => parent.postMessage({type: 'review-thread', page,
        id: mark.id, bounds: button.getBoundingClientRect().toJSON()}, '*'));
      markers.push({id: mark.id, button, block, range});
    }
    markerLayer.replaceChildren(...markers.map(marker => marker.button));
    if (CSS.highlights) CSS.highlights.set('bpfilter-review', new Highlight(...ranges));
    queueMarkerLayout();
  }

  addEventListener('message', event => {
    const message = event.data;
    if (event.source !== parent || !message) return;
    if (message.type === 'review-controls' && message.page === page) {
      canComment = message.canComment;
      activeThread = message.thread;
      if (!canComment) addComment.hidden = true;
      renderMarkers(message.marks);
      return;
    }
    if (message.type !== 'review-reveal' || message.mark.page !== page) return;
    const block = anchorBlock(message.mark);
    const range = anchoredRange(message.mark, block);
    block?.scrollIntoView({block: 'center', behavior: 'instant'});
    if (range) {
      const rect = range.getBoundingClientRect();
      if (rect.top < 0 || rect.bottom > innerHeight) {
        scrollBy({top: rect.top - innerHeight / 2, behavior: 'instant'});
      }
    }
    sendPosition(message.mark.id, range?.getBoundingClientRect() || block?.getBoundingClientRect());
    if (!range) return;
    const selected = getSelection();
    selected.removeAllRanges();
    selected.addRange(range);
  });

  parent.postMessage({type: 'review-ready', page}, '*');
})();

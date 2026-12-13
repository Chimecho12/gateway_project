// Only inspect the selected, completed result. Never read the composer or the login form.
(detailed => {
  if (location.href !== "http://127.0.0.1:8090/?panel=1") return null;
  const panel = document.querySelector(".tu-panel");
  if (!panel?.querySelector('[data-testid="session"]') || panel.querySelector(".tu-feed [role=status]")) return null;
  const result = panel.querySelector('.tu-feed [data-testid="result"]');
  const request = panel.querySelector(".tu-feed .tu-request");
  if (!result || !request) return null;
  const ref = result.querySelector(":scope > p.muted.small:last-child")?.textContent.trim();
  const id = /^요청 참조값\s+([a-f0-9]{12})…?(?:\s|$)/.exec(ref || "")?.[1];
  if (!id) return null;
  if (!detailed) return id;
  return {
    id, action: result.dataset.action,
    question: request.firstChild?.nodeType === 3 ? request.firstChild.textContent.slice(0, 4000) : "",
    docs: (request.querySelector(".mono")?.textContent.match(/\bD-\d{1,12}\b/g) || []).slice(0, 10),
    answer: result.querySelector('[data-testid="answer"]')?.textContent.slice(0, 8000) ?? null,
  };
})

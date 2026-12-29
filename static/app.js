const $ = (s) => document.querySelector(s);
// textContent only, so pasted email text can never run as HTML
const el = (tag, text = "", ...kids) => {
  const node = document.createElement(tag);
  node.textContent = text;
  node.append(...kids);
  return node;
};

async function api(path, body) {
  const res = await fetch(path, body && {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Request failed");
  return data;
}

function show(tab) {
  document.querySelectorAll("section").forEach((s) => (s.hidden = s.id !== tab));
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  if (tab === "results") dashboard().catch((e) => $("#dashboard").replaceChildren(el("p", e.message)));
}

const email = (m) => el("article", "", el("strong", m.subject), el("div", "From: " + m.sender), el("p", m.body));

async function loadQuiz() {
  const items = await api("/api/quiz");
  $("#examples").replaceChildren(el("h2", "Email examples"), ...[items[0], items[1]].map((m, i) => {
    const card = email(m);
    card.append(el("b", i ? "Looks safe: expected, with no request for secrets." : "Phishing: look-alike domain, urgency, password request."));
    return card;
  }));
  $("#questions").replaceChildren(...items.map((m, i) => {
    const card = email(m);
    for (const [label, value] of [["Phishing", "true"], ["Safe", "false"]]) {
      const radio = el("input");
      Object.assign(radio, { type: "radio", name: "q" + i, value, required: true });
      card.append(el("label", "", radio, " " + label));
    }
    return card;
  }));
}

function bindCheck(form, path, out) {
  $(form).addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const r = await api(path, Object.fromEntries(new FormData(event.target)));
      const bar = el("progress");
      Object.assign(bar, { max: 100, value: r.score });
      $(out).replaceChildren(el("article", "",
        el("h3", `${r.level}: ${r.score}/100`), bar,
        el("p", r.domain ? "Registered domain (estimate): " + r.domain : ""),
        el("ul", "", ...r.findings.map((f) => el("li", f.text))),
        el("p", "A low score does not prove it is safe. Verify through an official app or a known number.")));
    } catch (e) {
      $(out).replaceChildren(el("p", e.message));
    }
  });
}

async function dashboard() {
  const rows = await api("/api/scores");
  if (!rows.length) return $("#dashboard").replaceChildren(el("p", "No attempts yet. Take the quiz to see your progress."));
  const pct = rows.map((r) => Math.round((100 * r.score) / r.total));
  const average = Math.round(pct.reduce((a, b) => a + b) / pct.length);
  $("#dashboard").replaceChildren(
    el("p", `Attempts: ${rows.length}. Best: ${Math.max(...pct)}%. Average: ${average}%.`),
    ...rows.map((r, i) => {
      const bar = el("progress");
      Object.assign(bar, { max: 100, value: pct[i] });
      return el("article", `${r.created} UTC: ${r.score}/${r.total}`, bar);
    }));
}

$("#quizForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const answers = [...$("#questions").children].map((_, i) => form.get("q" + i) === "true");
  try {
    const r = await api("/api/quiz", { answers });
    $("#review").replaceChildren(el("h3", `You scored ${r.score} of ${r.total}`),
      ...r.review.map((q, i) => el("p", `${i + 1}. ${q.correct ? "Correct" : "Missed"}. ${q.why}`)));
  } catch (e) {
    $("#review").replaceChildren(el("p", e.message));
  }
});

document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
bindCheck("#urlForm", "/api/url", "#urlResult");
bindCheck("#emailForm", "/api/email", "#emailResult");
show("learn");
loadQuiz().catch((e) => $("#examples").replaceChildren(el("p", e.message)));

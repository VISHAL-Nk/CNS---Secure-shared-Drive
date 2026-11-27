const { JSDOM } = require("jsdom");
const BASE = process.env.SDRIVE_URL || "http://127.0.0.1:5077";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(username, steps) {
  const jar = {};
  const dom = await JSDOM.fromURL(BASE + "/", {
    runScripts: "dangerously", resources: "usable", pretendToBeVisual: true,
    beforeParse(window) {
      window.fetch = async (url, opts = {}) => {
        const headers = { ...(opts.headers || {}) };
        const ck = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
        if (ck) headers.cookie = ck;
        let body = opts.body;
        if (body instanceof window.FormData) {              // convert jsdom FormData -> node FormData
          const fd = new FormData();
          for (const [k, v] of body.entries()) fd.append(k, v);
          body = fd;
        }
        const res = await fetch(new URL(url, BASE), { ...opts, headers, body });
        for (const c of res.headers.getSetCookie()) { const [kv] = c.split(";"); const i = kv.indexOf("="); jar[kv.slice(0, i)] = kv.slice(i + 1); }
        return res;
      };
    },
  });
  const { document } = dom.window;
  await sleep(700);
  return { dom, document, window: dom.window };
}
const text = (el) => (el ? el.textContent : "");
const click = (el) => el.dispatchEvent(new (el.ownerDocument.defaultView.MouseEvent)("click", { bubbles: true }));
let failures = 0;
const check = (name, cond) => { console.log((cond ? "PASS " : "FAIL ") + name); if (!cond) failures++; };

(async () => {
  // ---------- faculty
  let { document: d, window } = await run();
  check("login screen shown with demo chips", d.querySelectorAll(".chip").length === 6);
  [...d.querySelectorAll(".chip")].find((c) => text(c).startsWith("faculty1")).click();
  d.querySelector("form").dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
  await sleep(900);
  check("faculty lands on drive with 4 folders", d.querySelectorAll(".folder-card").length === 4);
  check("faculty nav has Matrix/Users/Audit", [...d.querySelectorAll(".sidenav button")].map(text).join("|") === "My Drive|Access Matrix|Users|Audit Log");
  click(d.querySelector(".folder-card")); await sleep(700);
  check("folder view lists files with action buttons", d.querySelectorAll("table.grid tbody tr").length === 2 && d.querySelectorAll(".act").length === 10);
  check("faculty has no locked actions", d.querySelectorAll(".act.locked").length === 0);
  click([...d.querySelectorAll(".sidenav button")][1]); await sleep(900);
  check("matrix renders 6 rows x 10 cells", d.querySelectorAll("table.matrix tbody tr").length === 6 && d.querySelectorAll("td.cell").length === 60);
  const cell = d.querySelectorAll("td.cell")[0];
  click(cell); await sleep(200);
  check("cell editor modal opens with 3 checkboxes", d.querySelectorAll(".modal input[type=checkbox]").length === 3);
  click([...d.querySelectorAll(".modal button")].find((b) => text(b) === "Cancel")); await sleep(100);
  click([...d.querySelectorAll(".sidenav button")][3]); await sleep(900);
  check("audit table has rows", d.querySelectorAll("table.grid tbody tr").length >= 3);
  click([...d.querySelectorAll(".toolbar button")].find((b) => text(b) === "Verify chain")); await sleep(900);
  check("verify chain shows intact", text(d.querySelector(".chain-status")).includes("Chain intact"));
  click([...d.querySelectorAll(".sidenav button")][2]); await sleep(900);
  check("users view lists 6 users", d.querySelectorAll("table.grid tbody tr").length === 6);

  // ---------- student
  ({ document: d, window } = await run());
  [...d.querySelectorAll(".chip")].find((c) => text(c).startsWith("student1")).click();
  d.querySelector("form").dispatchEvent(new window.Event("submit", { bubbles: true, cancelable: true }));
  await sleep(900);
  const names = [...d.querySelectorAll(".folder-name")].map(text);
  check("student sees 3 folders, no Grades", names.join("|") === "Course Notes|Assignments|Submissions");
  check("student nav is only My Drive", d.querySelectorAll(".sidenav button").length === 1);
  click(d.querySelector(".folder-card")); await sleep(700);
  check("locked actions are marked for student", d.querySelectorAll(".act.locked").length > 0);
  const replace = [...d.querySelectorAll(".act")].find((b) => text(b) === "Replace" || text(b).includes("Delete"));
  click([...d.querySelectorAll(".act.locked")].find((b) => text(b).includes("Delete")) || replace); await sleep(300);
  click([...d.querySelectorAll(".modal button")].find((b) => text(b) === "Delete")); await sleep(900);
  check("denied delete shows a deny toast", [...d.querySelectorAll(".toast.deny")].some((t) => text(t).includes("Access denied")));
  click([...d.querySelectorAll(".act")].find((b) => text(b).includes("Preview"))); await sleep(700);
  check("preview modal shows decrypted text", text(d.querySelector("pre.preview")).includes("Lecture 1"));
  // XSS: names are text only
  check("no script/img elements injected into DOM", d.querySelectorAll("#app script, #app img[onerror]").length === 0);
  console.log(failures ? `\n${failures} FAILED` : "\nALL UI CHECKS PASSED");
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });

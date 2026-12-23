// Run the embedded page and its event handlers against in-memory DOM, timers
// and HTTP responses. The VM has no network, file or Android bridge APIs.
"use strict";
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const html = fs.readFileSync(__dirname + "/../ui/index.html", "utf8");
const app = fs.readFileSync(__dirname + "/../ui/app.js", "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));

function element(tag, attrs = "") {
  const handlers = {};
  const fields = Object.fromEntries([...attrs.matchAll(/([\w-]+)="([^"]*)"/g)].map(m => [m[1], m[2]]));
  return {
    tag, id: fields.id || "", value: fields.value || "", style: {}, dataset: {}, children: [],
    hidden: /\bhidden\b/.test(attrs), checked: /\bchecked\b/.test(attrs), disabled: false,
    classList: { add() {}, remove() {}, toggle() {} },
    set textContent(value) { this.children = []; this.text = value; },
    get textContent() { return (this.text || "") + this.children.map(c => c.textContent).join(""); },
    getAttribute(key) { return fields[key]; },
    setAttribute(key, value) { fields[key] = value; },
    removeAttribute(key) { delete fields[key]; },
    appendChild(child) { this.children.push(child); },
    addEventListener(type, fn) { (handlers[type] ||= new Set()).add(fn); },
    removeEventListener(type, fn) { handlers[type].delete(fn); },
    // Deliver even queued events that predate a disabled button.
    fire(type = "click") { for (const fn of handlers[type] || []) fn({target:this, preventDefault(){}}); },
    focus() {}, scrollIntoView() {}, closest(){ return null; },
    showModal() { this.open = true; },
    close(value) {
      assert.equal(this.open, true);
      this.open = false;
      if (value !== undefined) this.returnValue = value;
      this.fire("close");
    }
  };
}

const online = {host:"fixture.invalid", profile_id:"be5100", web_ok:true, ssh:{authenticated:true,open:true}};
const disconnected = {web_ok:false, ports:[80,22,23,9099].map(port=>({port,open:false})),
  profile_id:"be5100", support_tier:"full",
  // A local file may have supplied these historical facts.
  zteplus:{installed:true}, telnet:{enabled:true}};
const download = "/api/backups/download?path=synthetic-stock";

async function page(statuses) {
  const all = [...html.matchAll(/<([a-z0-9]+)\b([^>]+)>/g)].map(m=>element(m[1],m[2]));
  const get = id => all.find(el=>el.id===id);
  const document = element("document");
  document.getElementById = get;
  document.createElement = element;
  document.querySelectorAll = selector => {
    if (selector.startsWith("#")) return [get(selector.slice(1))].filter(Boolean);
    const m = /^(\w*)(?:\[([\w-]+)(?:="([^"]+)")?\])?$/.exec(selector);
    if (!m) return [];
    return all.filter(el => (!m[1] || el.tag===m[1]) && (!m[2] ||
      (m[3] ? el.getAttribute(m[2])===m[3] : el.getAttribute(m[2])!==undefined)));
  };
  const window = element("window");
  window.location = {search:"",protocol:"http:"};
  const calls = [], timers = [];
  let inspection = {ok:true, data:disconnected};
  const count = path => calls.filter(p=>p===path).length;
  async function fetch(path, opts) {
    calls.push(path);
    let response = {ok:true};
    switch (path) {
    case "/api/status": response = statuses.shift(); break;
    case "/api/profile": response.data = {host:online.host, auto_check_update:false}; break;
    case "/api/capabilities": response.platform = "android"; break;
    case "/api/artifacts": response.data = []; break;
    case "/api/backups": response.data = [{clean_stock:true, download_url:download}]; break;
    case "/api/connect": response.data = online; break;
    case "/api/inspect": response = inspection; break;
    case "/api/reconnect/close": assert.equal(JSON.parse(opts.body).receipt,"demo"); break;
    case "/api/install": throw new Error("response dropped");
    case "/api/stock-tuning/rollback":
      assert.equal(JSON.parse(opts.body).dry_run, true);
      response.data = {restored_count:1};
      break;
    case "/api/config": case "/api/discover": break;
    default: throw new Error("unexpected request: " + path);
    }
    return {ok:!response.httpError, json:async()=>response};
  }
  vm.runInNewContext(app, {document, window, location:window.location, EventSource:class {},
    fetch, setTimeout:(fn,delay)=>timers.push({fn,delay})}, {timeout:1000});
  document.fire("DOMContentLoaded");
  await tick();
  return {get, window, count, calls, setInspection(value){inspection=value;},
    async timer(delay) {
      const i = timers.findIndex(t=>t.delay===delay);
      assert.ok(i>=0,"missing timer "+delay);
      timers.splice(i,1)[0].fn();
      await tick();
    },
    help() {
      const n = calls.length;
      assert.equal(get("btn-help").disabled,false);
      get("btn-help").fire();
      assert.equal(get("help-dialog").open,true);
      assert.match(html, /id="offline-recovery"[\s\S]+?连回原路由器的 Wi-Fi[\s\S]+?重新检测/);
      get("help-dialog").close();
      assert.equal(calls.length,n);
    }};
}

(async()=>{
  const gui = await page([{ok:true,running:false}]);
  const {get, count} = gui;
  gui.help(); // available on the login screen
  get("gatePassword").value = "fixture";
  get("connect-form").fire("submit");
  get("connect-form").fire("submit");
  await tick();
  assert.equal(count("/api/connect"),1);
  assert.equal(get("workbench").hidden,false);
  const actions = get("vault-list").children[0].children.at(-1);
  const link = actions.children.find(el=>el.tag==="a");
  assert.equal(link.href,download);
  assert.equal(link.getAttribute("download"),"");
  assert.match(get("vault-storage-notice").textContent,/清除应用数据/);

  get("btn-quick-full").fire();
  get("btn-quick-full").fire();
  gui.window.fire("offline");
  gui.help();
  await tick();
  assert.equal(count("/api/install"),1);
  assert.equal(get("network-change").hidden,false);
  await gui.timer(500);
  assert.equal(count("/api/inspect"),1);
  assert.match(get("status").textContent,/待重连/);
  assert.doesNotMatch(get("status").textContent,/已关闭|已安装|未安装/);
  assert.equal(get("guide").hidden,true);
  // Ordinary reconnect must not lock out action buttons; only host_key_changed or busy tasks lock them.
  assert.equal(get("btn-quick-full").disabled,false);
  assert.equal(get("btn-reconnect-close").hidden,true);
  assert.match(get("run-badge").className,/warn/);
  gui.window.fire("online"); // restored internet alone proves nothing
  assert.equal(count("/api/inspect"),1);

  gui.setInspection({ok:true,data:{web_ok:false,ports:[{port:80,open:true}]}});
  get("btn-reconnect-inspect").fire();
  get("btn-inspect").fire();
  await tick();
  assert.equal(count("/api/inspect"),2);
  assert.equal(get("btn-quick-full").disabled,false);
  assert.equal(get("btn-reconnect-close").hidden,true);

  gui.setInspection({ok:true,data:online,reconnect:{pending:true,receipt:"demo",title:"核对安装"}});
  get("btn-inspect").fire();
  await tick();
  assert.equal(get("network-change").hidden,true);
  assert.equal(get("btn-quick-full").disabled,false);
  assert.equal(get("btn-reconnect-close").hidden,false);
  // Host key mismatch MUST lock out action buttons and block firing /api/install.
  gui.setInspection({ok:true,data:{...online,ssh:{authenticated:false,open:true,host_key_changed:true}},reconnect:{pending:true,receipt:"demo",title:"核对安装"}});
  get("btn-inspect").fire();
  await tick();
  assert.equal(get("btn-quick-full").disabled,true);
  get("btn-quick-full").fire();
  await tick();
  assert.equal(count("/api/install"),1);
  // A failed refresh must not leave the previous receipt on screen.
  gui.setInspection({ok:false});
  get("btn-inspect").fire();
  await tick();
  assert.equal(get("btn-reconnect-close").hidden,true);
  gui.setInspection({ok:true,data:online,reconnect:{pending:true,receipt:"demo",title:"核对安装"}});
  get("btn-inspect").fire();
  await tick();
  get("btn-reconnect-close").fire();
  get("btn-reconnect-close").fire();
  assert.equal(get("confirm-dialog").open, undefined);
  await tick();
  assert.equal(count("/api/reconnect/close"),1);
  assert.equal(get("reconnect").hidden,true);
  assert.equal(count("/api/install"),1);
  assert.equal(get("btn-quick-full").disabled,false);

  // Dismissing a new confirmation via Android Back must not inherit "ok".
  get("confirm-dialog").returnValue = "ok";
  assert.equal(get("confirm-dialog").returnValue,"ok");
  get("btn-stock-tuning-rollback").fire();
  get("btn-stock-tuning-rollback").fire();
  await tick();
  get("confirm-dialog").close();
  await tick();
  assert.equal(count("/api/stock-tuning/rollback"),1);
  assert.match(get("run-badge").textContent,/已取消/);

  // The fallback model returned by older offline probes must not switch
  // package families or discard the user's selected local Lite package.
  gui.setInspection({ok:true,data:{...online,profile_id:"e2631",support_tier:"lite_beta"}});
  get("btn-inspect").fire();
  await tick();
  get("zteplusXz").value = "zteplus-lite-arm5.xz";
  gui.setInspection({ok:true,data:disconnected});
  get("btn-inspect").fire();
  await tick();
  assert.equal(get("profile-pill").hidden,true);
  assert.equal(get("zteplusXz").value,"zteplus-lite-arm5.xz");

  // Reload during a background operation. Only explicit running:false can
  // finish the wait. Network errors or malformed replies never trigger writes.
  const resume = await page([{ok:true,running:true},{ok:true,running:false,httpError:true},
    {ok:false},{ok:true},{ok:true,running:true},{ok:true,running:false}]);
  for (const delay of [1500,2500,2500,2500,2000]) {
    resume.help();
    assert.equal(resume.get("btn-quick-full").disabled,true);
    resume.get("btn-quick-full").fire();
    await resume.timer(delay);
    assert.equal(resume.count("/api/inspect"),0);
  }
  await resume.timer(400);
  assert.equal(resume.count("/api/inspect"),1);
  assert.equal(resume.count("/api/install"),0);
  assert.equal(resume.get("btn-quick-full").disabled,false);
  assert.match(resume.get("reconnect-title").textContent,/当前状态未知/);
})().catch(err=>{console.error(err);process.exitCode=1;});

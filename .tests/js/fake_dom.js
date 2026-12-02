"use strict";
// A small stand-in for the browser DOM, enough for the panel's rendering code
// that builds tables with createElement/textContent. innerHTML serialises the
// tree back to markup and escapes text and attributes the way a browser does,
// so a test can still assert that hostile values never become markup.
// Assigning innerHTML stores the string as trusted markup, unparsed: only the
// panel's own fixed markup (a flag image, a placeholder) takes that path.

const VOID_ELEMENTS = new Set(["area", "br", "col", "hr", "img", "input", "link", "meta", "source", "wbr"]);

function escapeText(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function escapeAttribute(value) {
  return escapeText(value).replace(/"/g, "&quot;");
}

function kebab(name) {
  return name.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`);
}

class FakeText {
  constructor(data) {
    this.data = String(data);
    this.parentNode = null;
  }
  get textContent() { return this.data; }
  set textContent(value) { this.data = String(value ?? ""); }
  serialize() { return escapeText(this.data); }
}

class FakeMarkup {
  constructor(markup) {
    this.markup = String(markup);
    this.parentNode = null;
  }
  get textContent() { return this.markup.replace(/<[^>]*>/g, ""); }
  serialize() { return this.markup; }
}

class FakeParent {
  constructor() {
    this.childNodes = [];
    this.parentNode = null;
  }
  get children() { return this.childNodes.filter((node) => node instanceof FakeElement); }
  get firstChild() { return this.childNodes[0] || null; }
  appendChild(child) {
    if (child instanceof FakeFragment) {
      for (const node of [...child.childNodes]) this.appendChild(node);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  removeChild(child) {
    const index = this.childNodes.indexOf(child);
    if (index >= 0) this.childNodes.splice(index, 1);
    child.parentNode = null;
    return child;
  }
  append(...nodes) {
    for (const node of nodes) this.appendChild(typeof node === "string" ? new FakeText(node) : node);
  }
  replaceChildren(...nodes) {
    for (const node of this.childNodes) node.parentNode = null;
    this.childNodes = [];
    this.append(...nodes);
  }
  get textContent() { return this.childNodes.map((node) => node.textContent).join(""); }
  set textContent(value) {
    this.replaceChildren();
    const text = value === null || value === undefined ? "" : String(value);
    if (text) this.appendChild(new FakeText(text));
  }
  get innerHTML() { return this.childNodes.map((node) => node.serialize()).join(""); }
  set innerHTML(value) {
    this.replaceChildren();
    const markup = String(value ?? "");
    if (markup) this.appendChild(new FakeMarkup(markup));
  }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  addEventListener() {}
  removeEventListener() {}
}

class FakeFragment extends FakeParent {
  serialize() { return this.innerHTML; }
}

const REFLECTED = {className: "class", id: "id", title: "title", href: "href", target: "target",
  rel: "rel", type: "type", colSpan: "colspan", src: "src", alt: "alt", name: "name"};

class FakeElement extends FakeParent {
  constructor(tagName, namespaceURI = null) {
    super();
    this.tagName = String(tagName).toUpperCase();
    this.localName = String(tagName).toLowerCase();
    this.namespaceURI = namespaceURI;
    this.attributes = new Map();
    this.style = {setProperty() {}, removeProperty() {}};
    this.value = "";
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    const attributes = this.attributes;
    this.dataset = new Proxy({}, {
      get: (_target, key) => attributes.get(`data-${kebab(String(key))}`),
      set: (_target, key, value) => { attributes.set(`data-${kebab(String(key))}`, String(value)); return true; },
      deleteProperty: (_target, key) => { attributes.delete(`data-${kebab(String(key))}`); return true; },
    });
    const classes = () => (attributes.get("class") || "").split(/\s+/).filter(Boolean);
    this.classList = {
      contains: (name) => classes().includes(name),
      add: (...names) => attributes.set("class", [...new Set([...classes(), ...names])].join(" ")),
      remove: (...names) => attributes.set("class", classes().filter((name) => !names.includes(name)).join(" ")),
      toggle: (name, force) => {
        const on = force === undefined ? !classes().includes(name) : Boolean(force);
        if (on) this.classList.add(name); else this.classList.remove(name);
        return on;
      },
    };
    if (this.localName === "template") this.content = new FakeFragment();
  }
  setAttribute(name, value) { this.attributes.set(String(name).toLowerCase(), String(value)); }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  hasAttribute(name) { return this.attributes.has(name); }
  removeAttribute(name) { this.attributes.delete(name); }
  get innerHTML() { return super.innerHTML; }
  set innerHTML(value) {
    if (this.localName === "template") {
      this.content = new FakeFragment();
      const markup = String(value ?? "");
      if (markup) this.content.appendChild(new FakeMarkup(markup));
      return;
    }
    super.innerHTML = value;
  }
  get outerHTML() { return this.serialize(); }
  serialize() {
    const attributes = [...this.attributes].map(([name, value]) => ` ${name}="${escapeAttribute(value)}"`).join("");
    const hidden = this.hidden ? " hidden" : "";
    const open = `<${this.localName}${attributes}${hidden}>`;
    return VOID_ELEMENTS.has(this.localName) ? open : `${open}${this.innerHTML}</${this.localName}>`;
  }
}

for (const [property, attribute] of Object.entries(REFLECTED)) {
  Object.defineProperty(FakeElement.prototype, property, {
    get() { return this.attributes.get(attribute) ?? ""; },
    set(value) { this.attributes.set(attribute, String(value)); },
  });
}

// The document methods the rendering code calls; getElementById hands out one
// element per id, created on first use, so a test can read what was drawn.
function fakeDocument(extra = {}) {
  const elements = new Map();
  const document = {
    documentElement: {lang: "en"},
    createElement: (tag) => new FakeElement(tag),
    createElementNS: (namespace, tag) => new FakeElement(tag, namespace),
    createTextNode: (text) => new FakeText(text),
    createDocumentFragment: () => new FakeFragment(),
    addEventListener() {},
    removeEventListener() {},
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById(id) {
      if (!elements.has(id)) {
        const element = new FakeElement("div");
        element.id = id;
        elements.set(id, element);
      }
      return elements.get(id);
    },
    ...extra,
  };
  return {document, elements};
}

module.exports = {fakeDocument, FakeElement};

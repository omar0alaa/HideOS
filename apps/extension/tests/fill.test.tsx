import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import { findLoginForms } from "../src/content/detect";
import { fillForm, setFieldValue } from "../src/content/fill";

let root: Root | null = null;

afterEach(() => {
  if (root) act(() => root!.unmount());
  root = null;
  document.body.innerHTML = "";
});

function renderLogin(seen: { username: string; password: string; changes: number }) {
  function Login() {
    const [username, setUsername] = useState("");
    const [password, setPassword] = useState("");
    seen.username = username;
    seen.password = password;
    return (
      <form onSubmit={(e) => e.preventDefault()}>
        <input
          name="username"
          autoComplete="username"
          value={username}
          onChange={(e) => {
            seen.changes++;
            setUsername(e.target.value);
          }}
        />
        <input
          type="password"
          name="password"
          value={password}
          onChange={(e) => {
            seen.changes++;
            setPassword(e.target.value);
          }}
        />
        <button type="submit">Sign in</button>
      </form>
    );
  }
  const container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  act(() => root!.render(<Login />));
}

describe("filling fields so frameworks notice", () => {
  it("a React controlled input keeps the filled value (state updated via onChange)", () => {
    const seen = { username: "", password: "", changes: 0 };
    renderLogin(seen);
    const [form] = findLoginForms(document);
    expect(form?.step).toBe("login");

    act(() => {
      expect(fillForm(form!, { username: "omar0alaa", password: "s3cret-pass" })).toBe(true);
    });

    expect(seen.changes).toBeGreaterThanOrEqual(2);
    expect(seen.username).toBe("omar0alaa");
    expect(seen.password).toBe("s3cret-pass");
    // After React re-rendered from state, the DOM still shows the values.
    expect(document.querySelector<HTMLInputElement>('[name="username"]')!.value).toBe("omar0alaa");
    expect(document.querySelector<HTMLInputElement>('[name="password"]')!.value).toBe("s3cret-pass");
  });

  it("control: a plain `.value =` assignment is swallowed by React", () => {
    const seen = { username: "", password: "", changes: 0 };
    renderLogin(seen);
    const input = document.querySelector<HTMLInputElement>('[name="username"]')!;
    act(() => {
      input.value = "typed";
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(seen.changes).toBe(0);
    expect(seen.username).toBe("");
  });

  it("bypasses an instance-level value override (React-style value tracker)", () => {
    document.body.innerHTML = `<input id="x" />`;
    const input = document.getElementById("x") as HTMLInputElement;
    const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!;
    let tracked = "";
    Object.defineProperty(input, "value", {
      configurable: true,
      get() {
        return native.get!.call(this);
      },
      set(v: string) {
        tracked = v;
        native.set!.call(this, v);
      },
    });
    const events: string[] = [];
    input.addEventListener("input", (e) => {
      // The framework's check: did the DOM value move away from what it last set?
      if (native.get!.call(input) !== tracked) events.push(`input:${(e as InputEvent).inputType}`);
    });
    input.addEventListener("change", () => events.push("change"));

    setFieldValue(input, "hello");
    expect(native.get!.call(input)).toBe("hello");
    expect(tracked).toBe(""); // the tracker didn't see it, so the framework notices the change
    expect(events).toEqual(["input:insertReplacementText", "change"]);
  });

  it("never fills hidden fields", () => {
    document.body.innerHTML = `<form>
      <input name="user" style="display:none" />
      <input type="password" name="pw" />
      <button>Sign in</button></form>`;
    const [form] = findLoginForms(document);
    expect(form?.step).toBe("password_only");
    form!.username = document.querySelector<HTMLInputElement>('[name="user"]'); // even if handed one
    fillForm(form!, { username: "u", password: "p" });
    expect(document.querySelector<HTMLInputElement>('[name="user"]')!.value).toBe("");
    expect(document.querySelector<HTMLInputElement>('[name="pw"]')!.value).toBe("p");
  });

  it("doesn't fill sign-up or change-password forms", () => {
    document.body.innerHTML = `<form>
      <input type="email" name="email" />
      <input type="password" name="password" autocomplete="new-password" />
      <input type="password" name="confirm" autocomplete="new-password" />
      <button>Create account</button></form>`;
    const [form] = findLoginForms(document);
    expect(form?.step).toBe("signup");
    expect(fillForm(form!, { username: "u", password: "p" })).toBe(false);
  });
});

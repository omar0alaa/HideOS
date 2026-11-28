import { afterEach, describe, expect, it } from "vitest";
import { findLoginForms } from "../src/content/detect";
import { fillCard, fillIdentity, fillNewPassword, fillOtp } from "../src/content/formfill";
import { findCardForms, findPageForms } from "../src/content/forms";
import type { CardValues, IdentityValues } from "../src/shared/protocol";
import { loadFixture } from "./setup";

const field = (name: string) => document.querySelector<HTMLInputElement & HTMLSelectElement>(`[name="${name}"]`)!;

const VISA: CardValues = { holder: "Omar Alaa Khater", number: "4242424242424242", expiry: "04/29", cvv: "123", brand: "visa" };
const HOME: IdentityValues = {
  fullName: "Omar Alaa Khater",
  email: "omar@example.com",
  phone: "+966 55 123 4567",
  company: "Ehqaq",
  address1: "12 King Fahd Road",
  address2: "Apt 4",
  city: "Riyadh",
  region: "California",
  postalCode: "12345",
  country: "Saudi Arabia",
};

afterEach(() => {
  document.body.innerHTML = "";
});

describe("filling cards", () => {
  it("month and year <select>s, card type, never anything outside the card fields", () => {
    loadFixture("card-split.html");
    const [form] = findCardForms(document);
    expect(fillCard(form!, VISA)).toBe(6);
    expect(field("payment[number]").value).toBe("4242424242424242");
    expect(field("payment[name]").value).toBe("Omar Alaa Khater");
    expect(field("payment[month]").value).toBe("04");
    expect(field("payment[year]").value).toBe("2029");
    expect(field("payment[cvv]").value).toBe("123");
    expect(field("payment[type]").value).toBe("VI");
    expect(field("promo_code").value).toBe("");
  });

  it("one expiry field in the shape it shows", () => {
    loadFixture("card-noautocomplete.html");
    const [form] = findCardForms(document);
    fillCard(form!, VISA);
    expect(field("cardnumber").value).toBe("4242424242424242");
    expect(field("exp-date").value).toBe("04 / 29");
    expect(field("cvc").value).toBe("123");
    expect(field("ccname").value).toBe("Omar Alaa Khater");
  });

  it("2-digit year inputs, month options without leading zeros, split holder names", () => {
    document.body.innerHTML = `
      <form>
        <input name="n" autocomplete="cc-number" />
        <input name="first" autocomplete="cc-given-name" />
        <input name="last" autocomplete="cc-family-name" />
        <select name="m" autocomplete="cc-exp-month"><option value="">--</option>${[...Array(12)].map((_, i) => `<option value="${i + 1}">${i + 1}</option>`).join("")}</select>
        <input name="y" autocomplete="cc-exp-year" maxlength="2" placeholder="YY" />
      </form>`;
    const [form] = findCardForms(document);
    fillCard(form!, VISA);
    expect(field("m").value).toBe("4");
    expect(field("y").value).toBe("29");
    expect(field("first").value).toBe("Omar Alaa");
    expect(field("last").value).toBe("Khater");
  });

  it("year <select> with 2-digit values, month <select> with names", () => {
    document.body.innerHTML = `
      <form>
        <input name="n" autocomplete="cc-number" />
        <select name="m" autocomplete="cc-exp-month"><option>Month</option><option value="jan">January</option><option value="apr">April</option></select>
        <select name="y" autocomplete="cc-exp-year"><option>Year</option><option value="28">28</option><option value="29">29</option></select>
      </form>`;
    const [form] = findCardForms(document);
    fillCard(form!, VISA);
    expect(field("m").value).toBe("apr");
    expect(field("y").value).toBe("29");
  });

  it("an invisible field is never filled: a page can't harvest a card through hidden fields", () => {
    loadFixture("card-harvest.html");
    // Even if the hidden fields were part of the form, filling skips them.
    const form = { container: document.getElementById("pay")!, fields: [] as { el: HTMLInputElement; part: "number" | "csc" | "exp" | "name" | "exp_month" | "exp_year" }[] };
    form.fields.push({ el: field("num"), part: "number" });
    for (const [name, part] of [
      ["h1", "csc"],
      ["h2", "exp"],
      ["h3", "name"],
      ["h4", "exp_month"],
      ["h5", "exp_year"],
      ["h6", "csc"],
      ["h7", "name"],
      ["h8", "csc"],
    ] as const) {
      form.fields.push({ el: field(name), part });
    }
    expect(fillCard(form, VISA)).toBe(1);
    expect(field("num").value).toBe("4242424242424242");
    for (const name of ["h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"]) expect(field(name).value, name).toBe("");
  });

  it("a field hidden after detection is skipped at fill time, and so are read-only ones", () => {
    loadFixture("card-split.html");
    const [form] = findCardForms(document);
    field("payment[cvv]").style.display = "none";
    field("payment[name]").readOnly = true;
    fillCard(form!, VISA);
    expect(field("payment[cvv]").value).toBe("");
    expect(field("payment[name]").value).toBe("");
    expect(field("payment[number]").value).toBe("4242424242424242");
  });

  it("the PIN isn't in what a card fill gets, so there's nothing to fill it with", () => {
    expect(Object.keys(VISA)).not.toContain("pin");
  });
});

describe("filling identities", () => {
  it("names split, country and state <select>s matched by name or code", () => {
    loadFixture("address.html");
    const form = findPageForms(document, findLoginForms(document)).identities[0]!;
    fillIdentity(form, HOME);
    expect(field("firstName").value).toBe("Omar Alaa");
    expect(field("lastName").value).toBe("Khater");
    expect(field("company").value).toBe("Ehqaq");
    expect(field("address1").value).toBe("12 King Fahd Road");
    expect(field("address2").value).toBe("Apt 4");
    expect(field("city").value).toBe("Riyadh");
    expect(field("province").value).toBe("CA");
    expect(field("zip").value).toBe("12345");
    expect(field("countryCode").value).toBe("SA");
    expect(field("phone").value).toBe("+966 55 123 4567");
    expect(field("email").value).toBe("omar@example.com");
  });

  it("a country stored as a code picks the option by name", () => {
    loadFixture("address-noautocomplete.html");
    const form = findPageForms(document, findLoginForms(document)).identities[0]!;
    fillIdentity(form, { ...HOME, country: "ae" });
    expect(field("billing_country").value).toBe("AE");
    expect(field("billing_first_name").value).toBe("Omar Alaa");
    expect(field("billing_postcode").value).toBe("12345");
  });

  it("a full-name field, a middle-name field, and a street address text area", () => {
    document.body.innerHTML = `
      <form>
        <input name="full" autocomplete="name" />
        <input name="given" autocomplete="given-name" />
        <input name="middle" autocomplete="additional-name" />
        <input name="family" autocomplete="family-name" />
        <textarea name="street" autocomplete="street-address"></textarea>
        <input name="country" autocomplete="country-name" />
        <input name="hidden_city" autocomplete="address-level2" style="display:none" />
      </form>`;
    const form = findPageForms(document, []).identities[0]!;
    fillIdentity(form, { ...HOME, city: "Riyadh" });
    expect(field("full").value).toBe("Omar Alaa Khater");
    expect(field("given").value).toBe("Omar");
    expect(field("middle").value).toBe("Alaa");
    expect(field("family").value).toBe("Khater");
    expect(document.querySelector<HTMLTextAreaElement>("[name=street]")!.value).toBe("12 King Fahd Road\nApt 4");
    expect(field("country").value).toBe("Saudi Arabia");
    expect(field("hidden_city").value).toBe("");
  });
});

describe("filling codes and new passwords", () => {
  it("a 2FA code into one field, or one digit per box", () => {
    loadFixture("otp-github.html");
    let otp = findPageForms(document, []).otp[0]!;
    expect(fillOtp(otp, "123456")).toBe(true);
    expect(field("app_otp").value).toBe("123456");

    loadFixture("otp-boxes.html");
    otp = findPageForms(document, []).otp[0]!;
    expect(fillOtp(otp, "654321")).toBe(true);
    expect([...document.querySelectorAll<HTMLInputElement>(".digit")].map((b) => b.value).join("")).toBe("654321");
    // A code that doesn't fit the boxes isn't spread over them.
    expect(fillOtp(otp, "12345678")).toBe(false);
  });

  it("a strong password goes into the new password and its confirmation, not the current one", () => {
    loadFixture("signup.html");
    let form = findLoginForms(document)[0]!;
    expect(fillNewPassword(form, "Gen3rated!pw")).toBe(true);
    expect(field("password").value).toBe("Gen3rated!pw");
    expect(field("password_confirmation").value).toBe("Gen3rated!pw");

    loadFixture("change-password.html");
    form = findLoginForms(document)[0]!;
    fillNewPassword(form, "N3w!pw");
    expect(field("old_password").value).toBe("");
    expect(field("new_password").value).toBe("N3w!pw");
    expect(field("confirm_new_password").value).toBe("N3w!pw");
  });

  it("a hidden confirmation field stays empty", () => {
    document.body.innerHTML = `<form><input name="email" type="email" /><input name="pw" type="password" autocomplete="new-password" /><input name="pw2" type="password" id="confirm" style="opacity:0" /><button>Sign up</button></form>`;
    const form = findLoginForms(document)[0]!;
    fillNewPassword({ ...form, confirm: field("pw2") }, "x");
    expect(field("pw").value).toBe("x");
    expect(field("pw2").value).toBe("");
  });
});

import { afterEach, describe, expect, it } from "vitest";
import { findLoginForms } from "../src/content/detect";
import { findCardForms, findIdentityForms, findOtpFields, findPageForms, type CardForm, type IdentityForm } from "../src/content/forms";
import { loadFixture } from "./setup";

const byName = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`)!;
const page = () => findPageForms(document, findLoginForms(document));
const parts = (f: CardForm | IdentityForm) => f.fields.map((x) => [x.el.getAttribute("name"), x.part]);

afterEach(() => {
  document.body.innerHTML = "";
});

describe("one-time-code fields", () => {
  it("autocomplete=one-time-code (GitHub's 2FA page); the search box isn't one", () => {
    loadFixture("otp-github.html");
    const { otp, cards, identities } = page();
    expect(otp).toHaveLength(1);
    expect(otp[0]!.field).toBe(byName("app_otp"));
    expect(otp[0]!.boxes).toEqual([byName("app_otp")]);
    expect(cards).toEqual([]);
    expect(identities).toEqual([]);
    // And it isn't taken for a login's username.
    expect(findLoginForms(document)).toEqual([]);
  });

  it("an obvious code field without autocomplete: a label, or six digits", () => {
    document.body.innerHTML = `
      <form><label for="otp">Verification code</label><input id="otp" name="otc" type="text" inputmode="numeric" /><button>Verify</button></form>
      <form><input name="code" maxlength="6" placeholder="Code" /><button>Sign in</button></form>
      <form><input name="coupon_code" maxlength="6" placeholder="Coupon code" /><button>Apply</button></form>
      <form><input name="zip" maxlength="6" placeholder="Zip code" /></form>`;
    const found = findOtpFields(document, new Set()).map((o) => o.field.name);
    expect(found).toEqual(["otc", "code"]);
  });

  it("a row of one-digit boxes is one code field, its icon on the last box", () => {
    loadFixture("otp-boxes.html");
    const { otp } = page();
    expect(otp).toHaveLength(1);
    const boxes = [...document.querySelectorAll<HTMLInputElement>(".digit")];
    expect(otp[0]!.boxes).toEqual(boxes);
    expect(otp[0]!.field).toBe(boxes[5]);
  });

  it("a login form's fields are never code fields", () => {
    loadFixture("classic.html");
    expect(page().otp).toEqual([]);
  });
});

describe("payment forms", () => {
  it("autocomplete tokens, with month and year <select>s and a card type", () => {
    loadFixture("card-split.html");
    const cards = findCardForms(document);
    expect(cards).toHaveLength(1);
    expect(cards[0]!.container).toBe(document.getElementById("checkout"));
    expect(parts(cards[0]!)).toEqual([
      ["payment[number]", "number"],
      ["payment[name]", "name"],
      ["payment[month]", "exp_month"],
      ["payment[year]", "exp_year"],
      ["payment[cvv]", "csc"],
      ["payment[type]", "type"],
    ]);
    // The promo code is neither a card field nor a 2FA code.
    expect(page().otp).toEqual([]);
  });

  it("no autocomplete, no <form>: names and placeholders next to a card number", () => {
    loadFixture("card-noautocomplete.html");
    const cards = findCardForms(document);
    expect(cards).toHaveLength(1);
    expect(cards[0]!.container).toBe(document.querySelector(".payment-box"));
    expect(parts(cards[0]!)).toEqual([
      ["cardnumber", "number"],
      ["exp-date", "exp"],
      ["cvc", "csc"],
      ["ccname", "name"],
    ]);
  });

  it("without a card number there's no payment form, however card-like the rest", () => {
    document.body.innerHTML = `<form><input name="cvv" placeholder="CVV" /><input name="exp" placeholder="MM/YY" /><input name="name_on_card" /></form>`;
    expect(findCardForms(document)).toEqual([]);
    document.body.innerHTML = `<form><input name="gift_card_number" placeholder="Gift card number" /></form>`;
    expect(findCardForms(document)).toEqual([]);
  });

  it("hidden fields aren't part of a payment form", () => {
    loadFixture("card-harvest.html");
    const cards = findCardForms(document);
    expect(cards).toHaveLength(1);
    expect(parts(cards[0]!)).toEqual([["num", "number"]]);
  });
});

describe("address and contact forms", () => {
  it("autocomplete tokens with section words (shipping …), a state and a country <select>", () => {
    loadFixture("address.html");
    const { identities, cards, otp } = page();
    expect(cards).toEqual([]);
    expect(otp).toEqual([]);
    expect(identities).toHaveLength(1);
    expect(parts(identities[0]!)).toEqual([
      ["firstName", "given"],
      ["lastName", "family"],
      ["company", "organization"],
      ["address1", "line1"],
      ["address2", "line2"],
      ["city", "city"],
      ["province", "region"],
      ["zip", "postal"],
      ["countryCode", "country"],
      ["phone", "tel"],
      ["email", "email"],
    ]);
  });

  it("no autocomplete: field names and labels (a WooCommerce billing form)", () => {
    loadFixture("address-noautocomplete.html");
    const { identities } = page();
    expect(identities).toHaveLength(1);
    expect(parts(identities[0]!)).toEqual([
      ["billing_first_name", "given"],
      ["billing_last_name", "family"],
      ["billing_country", "country"],
      ["billing_address_1", "line1"],
      ["billing_city", "city"],
      ["billing_postcode", "postal"],
      ["billing_phone", "tel"],
    ]);
  });

  it("a login's email field, a newsletter box or a lone name isn't an address form", () => {
    loadFixture("email-password.html");
    expect(page().identities).toEqual([]);
    document.body.innerHTML = `<form><input type="email" name="email" placeholder="Your email" /><button>Subscribe</button></form>`;
    expect(page().identities).toEqual([]);
    document.body.innerHTML = `<form><input name="first_name" /><input name="last_name" /></form>`;
    expect(findIdentityForms(document, new Set())).toEqual([]);
  });

  it("a sign-up form with name fields: the names are an identity, the username stays a login", () => {
    document.body.innerHTML = `
      <form id="signup">
        <input name="given" autocomplete="given-name" />
        <input name="family" autocomplete="family-name" />
        <input name="email" type="email" autocomplete="email" />
        <input name="password" type="password" autocomplete="new-password" />
        <button type="submit">Create account</button>
      </form>`;
    const logins = findLoginForms(document);
    expect(logins[0]!.step).toBe("signup");
    expect(logins[0]!.username).toBe(byName("email"));
    const { identities } = findPageForms(document, logins);
    expect(parts(identities[0]!)).toEqual([
      ["given", "given"],
      ["family", "family"],
    ]);
  });
});

describe("sign-up forms", () => {
  it("a lone autocomplete=new-password field, or a password with a confirmation, is a sign-up", () => {
    document.body.innerHTML = `<form><input name="email" type="email" autocomplete="username" /><input name="pw" type="password" autocomplete="new-password" /><button>Sign up</button></form>`;
    expect(findLoginForms(document)[0]!.step).toBe("signup");
    loadFixture("signup.html");
    const f = findLoginForms(document)[0]!;
    expect(f.step).toBe("signup");
    expect(f.confirm).toBe(byName("password_confirmation"));
  });
});

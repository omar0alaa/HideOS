import { describe, expect, it } from "vitest";
import {
  brandMatches,
  combinedExpiry,
  countryInfo,
  countryMatches,
  monthMatches,
  parseExpiry,
  regionMatches,
  splitName,
  yearForField,
  yearMatches,
} from "../src/content/split";

describe("card expiry", () => {
  it("reads what the vault stores, and refuses nonsense", () => {
    expect(parseExpiry("04/29")).toEqual({ month: 4, year: 2029 });
    expect(parseExpiry("4/2029")).toEqual({ month: 4, year: 2029 });
    expect(parseExpiry("12-30")).toEqual({ month: 12, year: 2030 });
    expect(parseExpiry("0429")).toEqual({ month: 4, year: 2029 });
    for (const bad of ["", "13/29", "00/29", "4/2", "429", "042029", "ab/cd"]) expect(parseExpiry(bad), bad).toBeNull();
  });

  it("one field: the format it shows, else its maxlength, else MM/YY", () => {
    const exp = { month: 4, year: 2029 };
    expect(combinedExpiry(exp, { text: "exp-date MM / YY" })).toBe("04 / 29");
    expect(combinedExpiry(exp, { text: "Expiration (MM/YYYY)" })).toBe("04/2029");
    expect(combinedExpiry(exp, { text: "MMYY" })).toBe("0429");
    expect(combinedExpiry(exp, { text: "Ablaufdatum MM/JJ" })).toBe("04/29");
    expect(combinedExpiry(exp, { text: "expiry", maxLength: 4 })).toBe("0429");
    expect(combinedExpiry(exp, { text: "expiry", maxLength: 5 })).toBe("04/29");
    expect(combinedExpiry(exp, { text: "expiry", maxLength: 7 })).toBe("04/2029");
    expect(combinedExpiry(exp, { text: "expiry", maxLength: -1 })).toBe("04/29");
    expect(combinedExpiry(exp, { text: "", type: "month" })).toBe("2029-04");
  });

  it("year fields: 2 digits when the field says so, else 4", () => {
    const exp = { month: 11, year: 2027 };
    expect(yearForField(exp, { text: "Year", maxLength: 2 })).toBe("27");
    expect(yearForField(exp, { text: "exp_year YY" })).toBe("27");
    expect(yearForField(exp, { text: "exp_year YYYY" })).toBe("2027");
    expect(yearForField(exp, { text: "Year", maxLength: 4 })).toBe("2027");
    expect(yearForField(exp, { text: "Year" })).toBe("2027");
  });

  it("month and year <option>s in the shapes shops use", () => {
    for (const o of ["04", "4", "April", "Apr", "apr.", "04 - April", "4 (Apr)"]) expect(monthMatches(o, 4), o).toBe(true);
    for (const o of ["", "Month", "14", "May", "03", "Ap"]) expect(monthMatches(o, 4), o).toBe(false);
    expect(monthMatches("Sept", 9)).toBe(true);
    expect(monthMatches("12", 12)).toBe(true);
    expect(monthMatches("1", 12)).toBe(false);
    expect(yearMatches("2029", 2029)).toBe(true);
    expect(yearMatches("29", 2029)).toBe(true);
    expect(yearMatches("2028", 2029)).toBe(false);
  });

  it("card types by network name or code", () => {
    expect(brandMatches("VI", "Visa", "visa")).toBe(true);
    expect(brandMatches("MC", "Master Card", "mastercard")).toBe(true);
    expect(brandMatches("amex", "", "amex")).toBe(true);
    expect(brandMatches("AE", "American Express", "visa")).toBe(false);
    expect(brandMatches("", "", "")).toBe(false);
  });
});

describe("names", () => {
  it("first word given, last word family, the rest middle names", () => {
    expect(splitName("Omar Khater")).toEqual({ given: "Omar", additional: "", family: "Khater" });
    expect(splitName("  Omar   Alaa  Khater ")).toEqual({ given: "Omar", additional: "Alaa", family: "Khater" });
    expect(splitName("Cher")).toEqual({ given: "Cher", additional: "", family: "" });
    expect(splitName("")).toEqual({ given: "", additional: "", family: "" });
  });

  it("particles stay with the family name, suffixes too", () => {
    expect(splitName("Ludwig van Beethoven")).toEqual({ given: "Ludwig", additional: "", family: "van Beethoven" });
    expect(splitName("Mohammed bin Salman")).toEqual({ given: "Mohammed", additional: "", family: "bin Salman" });
    expect(splitName("Maria de la Cruz")).toEqual({ given: "Maria", additional: "", family: "de la Cruz" });
    expect(splitName("Martin Luther King Jr.")).toEqual({ given: "Martin", additional: "Luther", family: "King Jr." });
  });

  it("Last, First is read as written", () => {
    expect(splitName("Khater, Omar Alaa")).toEqual({ given: "Omar", additional: "Alaa", family: "Khater" });
  });
});

describe("countries and regions", () => {
  it("a code or a name, either way round", () => {
    expect(countryInfo("sa")).toEqual({ code: "SA", name: "Saudi Arabia" });
    expect(countryInfo("Saudi Arabia")).toEqual({ code: "SA", name: "Saudi Arabia" });
    expect(countryInfo("USA").code).toBe("US");
    expect(countryInfo("UK").code).toBe("GB");
    expect(countryInfo("Atlantis")).toEqual({ code: null, name: "Atlantis" });
  });

  it("matches <option>s by value or text", () => {
    expect(countryMatches("SA", "Saudi Arabia", "Saudi Arabia")).toBe(true);
    expect(countryMatches("sa", "", "SA")).toBe(true);
    expect(countryMatches("682", "Saudi Arabia", "SA")).toBe(true);
    expect(countryMatches("US", "United States", "USA")).toBe(true);
    expect(countryMatches("", "United States (US)", "US")).toBe(true);
    expect(countryMatches("NE", "Niger", "Nigeria")).toBe(false);
    expect(countryMatches("NG", "Nigeria", "Niger")).toBe(false);
    expect(countryMatches("AE", "United Arab Emirates", "SA")).toBe(false);
  });

  it("US states by code or name", () => {
    expect(regionMatches("CA", "California", "California")).toBe(true);
    expect(regionMatches("CA", "California", "ca")).toBe(true);
    expect(regionMatches("ny", "", "New York")).toBe(true);
    expect(regionMatches("TX", "Texas", "California")).toBe(false);
    expect(regionMatches("RUH", "Riyadh Province", "Riyadh Province")).toBe(true);
  });
});

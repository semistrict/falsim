/**
 * Linux evdev constants and helpers for deterministic paravirtual HID input.
 * Linux evdev HID event helpers for paravirtual keyboard and pointer input.
 */

export const EV_SYN = 0;
export const EV_KEY = 1;
export const EV_REL = 2;
export const EV_ABS = 3;

export const SYN_REPORT = 0;
export const ABS_X = 0;
export const ABS_Y = 1;
export const REL_HWHEEL = 6;
export const REL_WHEEL = 8;

export const BTN_LEFT = 0x110;
export const BTN_RIGHT = 0x111;
export const BTN_MIDDLE = 0x112;
export const KEY_LEFTSHIFT = 42;

export type HidEventTuple = readonly [number, number, number];

export const KEY_NAMES: Record<string, number> = {
  esc: 1,
  escape: 1,
  "1": 2,
  "2": 3,
  "3": 4,
  "4": 5,
  "5": 6,
  "6": 7,
  "7": 8,
  "8": 9,
  "9": 10,
  "0": 11,
  minus: 12,
  "-": 12,
  equal: 13,
  "=": 13,
  backspace: 14,
  tab: 15,
  q: 16,
  w: 17,
  e: 18,
  r: 19,
  t: 20,
  y: 21,
  u: 22,
  i: 23,
  o: 24,
  p: 25,
  "[": 26,
  "]": 27,
  enter: 28,
  return: 28,
  ctrl: 29,
  leftctrl: 29,
  a: 30,
  s: 31,
  d: 32,
  f: 33,
  g: 34,
  h: 35,
  j: 36,
  k: 37,
  l: 38,
  ";": 39,
  "'": 40,
  "`": 41,
  shift: 42,
  leftshift: 42,
  "\\": 43,
  z: 44,
  x: 45,
  c: 46,
  v: 47,
  b: 48,
  n: 49,
  m: 50,
  ",": 51,
  ".": 52,
  "/": 53,
  rightshift: 54,
  alt: 56,
  leftalt: 56,
  space: 57,
  " ": 57,
  home: 102,
  up: 103,
  pageup: 104,
  left: 105,
  right: 106,
  end: 107,
  down: 108,
  pagedown: 109,
  delete: 111,
};

export const SHIFTED_CHARS: Record<string, number> = {
  "!": 2,
  "@": 3,
  "#": 4,
  $: 5,
  "%": 6,
  "^": 7,
  "&": 8,
  "*": 9,
  "(": 10,
  ")": 11,
  _: 12,
  "+": 13,
  "{": 26,
  "}": 27,
  ":": 39,
  '"': 40,
  "~": 41,
  "|": 43,
  "<": 51,
  ">": 52,
  "?": 53,
};

export const BUTTON_CODES: Record<string, number> = {
  left: BTN_LEFT,
  right: BTN_RIGHT,
  middle: BTN_MIDDLE,
};

/** Encodes pixel `(x, y)` into normalized `0..32767` evdev `EV_ABS` events. */
export function absMoveEvents(
  x: number,
  y: number,
  width: number = 1280,
  height: number = 720,
): HidEventTuple[] {
  const ax = Math.max(0, Math.min(32767, Math.round((x * 32767) / Math.max(1, width - 1))));
  const ay = Math.max(0, Math.min(32767, Math.round((y * 32767) / Math.max(1, height - 1))));
  return [
    [EV_ABS, ABS_X, ax],
    [EV_ABS, ABS_Y, ay],
    [EV_SYN, SYN_REPORT, 0],
  ];
}

export function buttonCode(button: string): number {
  const code = BUTTON_CODES[button.toLowerCase()];
  if (code === undefined) {
    throw new RangeError(
      `unknown mouse button ${JSON.stringify(button)} (expected left, right, middle)`,
    );
  }
  return code;
}

export function keyCode(keyName: string): number {
  const code = KEY_NAMES[keyName.toLowerCase()];
  if (code === undefined) {
    throw new RangeError(`unknown key name ${JSON.stringify(keyName)}`);
  }
  return code;
}

/** Returns `[pressEvents, releaseEvents]` for one ASCII character. */
export function charPressRelease(ch: string): [HidEventTuple[], HidEventTuple[]] {
  if (ch === "\n") {
    const code = KEY_NAMES.enter;
    return [
      [
        [EV_KEY, code, 1],
        [EV_SYN, SYN_REPORT, 0],
      ],
      [
        [EV_KEY, code, 0],
        [EV_SYN, SYN_REPORT, 0],
      ],
    ];
  }
  if (ch === "\t") {
    const code = KEY_NAMES.tab;
    return [
      [
        [EV_KEY, code, 1],
        [EV_SYN, SYN_REPORT, 0],
      ],
      [
        [EV_KEY, code, 0],
        [EV_SYN, SYN_REPORT, 0],
      ],
    ];
  }
  if (ch >= "A" && ch <= "Z") {
    const code = KEY_NAMES[ch.toLowerCase()];
    return [
      [
        [EV_KEY, KEY_LEFTSHIFT, 1],
        [EV_KEY, code, 1],
        [EV_SYN, SYN_REPORT, 0],
      ],
      [
        [EV_KEY, code, 0],
        [EV_KEY, KEY_LEFTSHIFT, 0],
        [EV_SYN, SYN_REPORT, 0],
      ],
    ];
  }
  if (ch in SHIFTED_CHARS) {
    const code = SHIFTED_CHARS[ch];
    return [
      [
        [EV_KEY, KEY_LEFTSHIFT, 1],
        [EV_KEY, code, 1],
        [EV_SYN, SYN_REPORT, 0],
      ],
      [
        [EV_KEY, code, 0],
        [EV_KEY, KEY_LEFTSHIFT, 0],
        [EV_SYN, SYN_REPORT, 0],
      ],
    ];
  }
  if (ch in KEY_NAMES) {
    const code = KEY_NAMES[ch];
    return [
      [
        [EV_KEY, code, 1],
        [EV_SYN, SYN_REPORT, 0],
      ],
      [
        [EV_KEY, code, 0],
        [EV_SYN, SYN_REPORT, 0],
      ],
    ];
  }
  throw new RangeError(`unsupported ASCII character ${JSON.stringify(ch)} in typeText`);
}

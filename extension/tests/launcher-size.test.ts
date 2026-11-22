import { describe, expect, it } from 'vitest';

import {
  computeLauncherSize,
  displayAt,
  LAUNCHER_FALLBACK,
  LAUNCHER_MAX,
  LAUNCHER_MIN,
  LAUNCHER_RATIO,
  sizeForWorkArea,
  type DisplayLike,
} from '../lib/launcher-size';

/**
 * wui 弹窗尺寸契约（vipper utils/launcherSize.ts 移植）：
 * - workArea × 5/6，clamp 到 [900×600, 1600×900]；
 * - 按来源窗口中心点命中的显示器计算（多显示器各自适配）；
 * - 命中失败回退主显示器；无显示器信息回退 1600×900。
 */

const primary: DisplayLike = {
  bounds: { left: 0, top: 0, width: 1920, height: 1080 },
  workArea: { left: 0, top: 0, width: 1920, height: 1040 },
  isPrimary: true,
};
const secondary: DisplayLike = {
  bounds: { left: 1920, top: 0, width: 2560, height: 1440 },
  workArea: { left: 1920, top: 0, width: 2560, height: 1400 },
  isPrimary: false,
};

describe('sizeForWorkArea', () => {
  it('1920×1080 workArea → 1600×900（5/6 恰为上限）', () => {
    expect(sizeForWorkArea({ left: 0, top: 0, width: 1920, height: 1080 })).toEqual({
      width: 1600,
      height: 900,
    });
  });

  it('超大显示器 clamp 到 1600×900 上限', () => {
    const size = sizeForWorkArea({ left: 0, top: 0, width: 5120, height: 2880 });
    expect(size).toEqual({ width: LAUNCHER_MAX.width, height: LAUNCHER_MAX.height });
  });

  it('小显示器 clamp 到 900×600 下限', () => {
    const size = sizeForWorkArea({ left: 0, top: 0, width: 800, height: 500 });
    expect(size).toEqual({ width: LAUNCHER_MIN.width, height: LAUNCHER_MIN.height });
  });

  it('中间值按比例取整', () => {
    const size = sizeForWorkArea({ left: 0, top: 0, width: 1200, height: 800 });
    expect(size).toEqual({
      width: Math.round(1200 * LAUNCHER_RATIO),
      height: Math.round(800 * LAUNCHER_RATIO),
    });
  });
});

describe('displayAt', () => {
  it('命中包含点的显示器（含左/上边界，不含右/下边界）', () => {
    expect(displayAt([primary, secondary], 100, 100)).toBe(primary);
    expect(displayAt([primary, secondary], 1920, 100)).toBe(secondary);
    expect(displayAt([primary, secondary], 1919, 1079)).toBe(primary);
  });

  it('无命中返回 undefined', () => {
    expect(displayAt([primary], 5000, 5000)).toBeUndefined();
    expect(displayAt([], 0, 0)).toBeUndefined();
  });
});

describe('computeLauncherSize', () => {
  it('来源窗口中心点命中的显示器决定尺寸', () => {
    // 来源窗口在主显示器中央
    expect(
      computeLauncherSize([primary, secondary], { left: 100, top: 100, width: 800, height: 600 }),
    ).toEqual(sizeForWorkArea(primary.workArea));
    // 来源窗口在副显示器中央
    expect(
      computeLauncherSize([primary, secondary], {
        left: 2100,
        top: 100,
        width: 800,
        height: 600,
      }),
    ).toEqual(sizeForWorkArea(secondary.workArea));
  });

  it('来源窗口坐标缺失 → 主显示器', () => {
    expect(computeLauncherSize([primary, secondary], undefined)).toEqual(
      sizeForWorkArea(primary.workArea),
    );
    expect(computeLauncherSize([primary, secondary], {})).toEqual(
      sizeForWorkArea(primary.workArea),
    );
  });

  it('中心点未命中任何显示器 → 主显示器', () => {
    expect(
      computeLauncherSize([primary], { left: 4000, top: 100, width: 800, height: 600 }),
    ).toEqual(sizeForWorkArea(primary.workArea));
  });

  it('无显示器信息 → 1600×900 回退', () => {
    expect(computeLauncherSize([], undefined)).toEqual({ ...LAUNCHER_FALLBACK });
    expect(computeLauncherSize([], { left: 0, top: 0, width: 100, height: 100 })).toEqual({
      ...LAUNCHER_FALLBACK,
    });
  });
});

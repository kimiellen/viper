import { describe, expect, it } from 'vitest';

import { genPassword, genUsername } from '../lib/generator';

describe('generator（vipper 生成器移植）', () => {
  it('genUsername：单词截断到 wordLen + digitLen 位数字', () => {
    for (let i = 0; i < 20; i++) {
      const u = genUsername(10, 2);
      expect(u).toMatch(/^[a-z]{10}[2-9]{2}$/);
    }
  });

  it('genPassword：长度正确，每类字符至少出现一次', () => {
    for (let i = 0; i < 20; i++) {
      const p = genPassword(16, true);
      expect(p).toHaveLength(16);
      expect(p).toMatch(/[a-z]/);
      expect(p).toMatch(/[A-Z]/);
      expect(p).toMatch(/[2-9]/);
      expect(p).toMatch(/[#$!%&*+=?@-]/);
      const noSym = genPassword(12, false);
      expect(noSym).toMatch(/^[a-zA-Z2-9]{12}$/);
    }
  });

  it('genPassword 长度下限为字符类数', () => {
    expect(genPassword(2, true)).toHaveLength(4);
    expect(genPassword(1, false)).toHaveLength(3);
  });
});

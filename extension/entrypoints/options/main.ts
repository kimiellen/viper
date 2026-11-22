import '../../lib/ui/base.css';

import { applyTheme, loadPrefs } from '../../lib/ui/prefs';

/**
 * Options page: 仅承载主题（wui Settings → 常规 接管全部设置与 git
 * 三按钮后，这里不再有任何 git 设置；spec：options 不保留 git）。
 */
void loadPrefs().then((prefs) => applyTheme(prefs.theme));

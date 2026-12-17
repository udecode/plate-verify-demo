import {
  BaseBlockquotePlugin,
  BaseHeadingPlugin,
  BaseParagraphPlugin,
} from 'platejs';
import { AuthoredPlugin } from 'platejs/authored';
import { BaseLockPlugin } from 'platejs/lock';

export const DemoEditorPlugins = [
  BaseParagraphPlugin,
  BaseHeadingPlugin,
  BaseBlockquotePlugin,
  BaseLockPlugin,
  AuthoredPlugin,
];

export default DemoEditorPlugins;

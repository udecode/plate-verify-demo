import { createDemoSecurityKernel } from './src/security-policy';

const kernel = createDemoSecurityKernel();

export default {
  entry: './src/editor.ts',
  exportName: 'DemoEditorPlugins',
  securityKernel: kernel,
  securityProfile: kernel.profile,
  suites: 'auto',
};

'use strict';
module.exports = {
  prefix: 'zovoJavaCheckstyle',
  triesKey: 'zovoJavaCheckstyle.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditJavaQualityConfig', title: 'Audit Java quality config', command: 'zovoJavaCheckstyle.auditJavaQualityConfig' },
    { id: 'diffJavaQualityConfig', title: 'Compare two Java quality configs', command: 'zovoJavaCheckstyle.diffJavaQualityConfig' },
    { id: 'exportJavaQualityInventory', title: 'Export Java quality config report', command: 'zovoJavaCheckstyle.exportJavaQualityInventory' },
  ],
};

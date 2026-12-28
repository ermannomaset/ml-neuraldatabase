// Writes ref_state1.ndb, ref_state2.ndb, ref_state3.ndb (created, B1, B2) into the current directory with refvec.js's functions.
'use strict';
const fs = require('fs'), r = require('./refvec.js');
const created = r.createArchive(r.PASS, r.SALT, r.LOGN);
[created, ...[...r.run(created, r.SEQ_B)].map(x => x[1])].forEach((S, i) => {
  const im = r.image(S), name = `ref_state${i + 1}.ndb`;
  fs.writeFileSync(name, im.file); console.log(`${name}: ${im.file.length} bytes, state ${im.state}`);
});

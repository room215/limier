const pkgName = process.env.LIMIER_PACKAGE;

if (!pkgName) {
  console.log("limier fixture: LIMIER_PACKAGE not set, skipping require");
  process.exit(0);
}

try {
  require(pkgName);
  console.log(`limier fixture: required ${pkgName}`);
} catch (err) {
  console.log(`limier fixture: require(${pkgName}) failed: ${err.message}`);
}

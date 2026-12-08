import { TransactionSignature } from "@bsv/sdk/primitives";
// src/signing-context.ts
const MAX_SATOSHIS = 0x775f05a074000;
const MAX_UINT32 = 4294967295;
function requireUInt32(value, name) {
	if (!Number.isSafeInteger(value) || value < 0 || value > MAX_UINT32) throw new Error(`${name} must be an unsigned 32-bit integer`);
	return value;
}
function requireSatoshis(value, name) {
	if (!Number.isSafeInteger(value) || value < 0 || value > MAX_SATOSHIS) throw new Error(`${name} must be a valid number of satoshis`);
	return value;
}
function requireTxid(value, name) {
	if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) throw new Error(`${name} must be a 32-byte hexadecimal transaction ID`);
	return value.toLowerCase();
}
function requireScript(value, name) {
	if (value == null || typeof value !== "object" || typeof value.toHex !== "function") throw new Error(`${name} must be a Script`);
	const hex = value.toHex();
	if (typeof hex !== "string" || !/^(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new Error(`${name} must serialize to a hexadecimal script`);
	return value;
}
function signatureScope(txOrSignOutputs, inputIndexOrAnyoneCanPay, maybeSignOutputs, maybeAnyoneCanPay) {
	const hasTransaction = typeof txOrSignOutputs === "object";
	const tx = hasTransaction ? txOrSignOutputs : void 0;
	const inputIndex = hasTransaction ? inputIndexOrAnyoneCanPay : void 0;
	const signOutputs = hasTransaction ? maybeSignOutputs : txOrSignOutputs;
	const anyoneCanPay = hasTransaction ? maybeAnyoneCanPay : inputIndexOrAnyoneCanPay;
	if (signOutputs !== "all" && signOutputs !== "none" && signOutputs !== "single") throw new Error("signOutputs must be \"all\", \"none\", or \"single\"");
	if (typeof anyoneCanPay !== "boolean") throw new TypeError("anyoneCanPay must be a boolean");
	if (tx !== void 0) {
		if (!Number.isSafeInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) throw new Error(`Transaction input ${String(inputIndex)} does not exist`);
		if (signOutputs === "single" && inputIndex >= tx.outputs.length) throw new Error("SIGHASH_SINGLE requires an output at the signing input index");
	}
	let scope = TransactionSignature.SIGHASH_FORKID;
	if (signOutputs === "all") scope |= TransactionSignature.SIGHASH_ALL;
	if (signOutputs === "none") scope |= TransactionSignature.SIGHASH_NONE;
	if (signOutputs === "single") scope |= TransactionSignature.SIGHASH_SINGLE;
	if (anyoneCanPay) scope |= TransactionSignature.SIGHASH_ANYONECANPAY;
	return scope;
}
function resolveBoundSource(tx, inputIndex, providedSourceSatoshis, providedLockingScript) {
	if (!Number.isSafeInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) throw new Error(`Transaction input ${inputIndex} does not exist`);
	const input = tx.inputs[inputIndex];
	const sourceOutputIndex = requireUInt32(input.sourceOutputIndex, "input.sourceOutputIndex");
	const providedTXID = input.sourceTXID === void 0 ? void 0 : requireTxid(input.sourceTXID, "input.sourceTXID");
	const embeddedTXID = input.sourceTransaction === void 0 ? void 0 : requireTxid(input.sourceTransaction.id("hex"), "input.sourceTransaction ID");
	if (providedTXID !== void 0 && embeddedTXID !== void 0 && providedTXID !== embeddedTXID) throw new Error("input.sourceTXID does not match input.sourceTransaction");
	const sourceTXID = providedTXID ?? embeddedTXID;
	if (sourceTXID === void 0) throw new Error("The input sourceTXID or sourceTransaction is required for signing");
	const sourceOutput = input.sourceTransaction?.outputs[sourceOutputIndex];
	if (input.sourceTransaction !== void 0 && sourceOutput == null) throw new Error(`input.sourceTransaction has no output at index ${sourceOutputIndex}`);
	const explicitSatoshis = providedSourceSatoshis === void 0 ? void 0 : requireSatoshis(providedSourceSatoshis, "sourceSatoshis");
	const embeddedSatoshis = sourceOutput?.satoshis === void 0 ? void 0 : requireSatoshis(sourceOutput.satoshis, "source output satoshis");
	if (explicitSatoshis !== void 0 && embeddedSatoshis !== void 0 && explicitSatoshis !== embeddedSatoshis) throw new Error("sourceSatoshis does not match input.sourceTransaction output");
	const sourceSatoshis = explicitSatoshis ?? embeddedSatoshis;
	if (sourceSatoshis === void 0) throw new Error("The sourceSatoshis or input sourceTransaction is required for signing");
	const explicitScript = providedLockingScript === void 0 ? void 0 : requireScript(providedLockingScript, "lockingScript");
	const embeddedScript = sourceOutput?.lockingScript === void 0 ? void 0 : requireScript(sourceOutput.lockingScript, "source output lockingScript");
	if (explicitScript !== void 0 && embeddedScript !== void 0 && explicitScript.toHex().toLowerCase() !== embeddedScript.toHex().toLowerCase()) throw new Error("lockingScript does not match input.sourceTransaction output");
	const lockingScript = explicitScript ?? embeddedScript;
	if (lockingScript === void 0) throw new Error("The lockingScript or input sourceTransaction is required for signing");
	return {
		sourceTXID,
		sourceSatoshis,
		lockingScript
	};
}
function boundPreimage(tx, inputIndex, source, scope, subscript = source.lockingScript) {
	const input = tx.inputs[inputIndex];
	const sourceOutputIndex = requireUInt32(input.sourceOutputIndex, "input.sourceOutputIndex");
	const inputSequence = requireUInt32(input.sequence ?? MAX_UINT32, "input.sequence");
	requireUInt32(scope, "signature scope");
	return TransactionSignature.format({
		sourceTXID: source.sourceTXID,
		sourceOutputIndex,
		sourceSatoshis: source.sourceSatoshis,
		transactionVersion: tx.version,
		otherInputs: tx.inputs.filter((_, index) => index !== inputIndex),
		allInputs: tx.inputs,
		inputIndex,
		outputs: tx.outputs,
		inputSequence,
		subscript,
		lockTime: tx.lockTime,
		scope
	});
}
export { boundPreimage, resolveBoundSource, signatureScope };

//# sourceMappingURL=signing-context.js.map
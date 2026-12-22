const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

// Compile the single master config.yml into a minified, production-ready config.json
const rawYml = fs.readFileSync(path.join(__dirname, '../config.yml'), 'utf8');

// 💡 Using FAILSAFE_SCHEMA to treat all scalars as raw strings!
// This solves the painful YAML auto-coercion issues where hex hashes resembling scientific notation 
// (e.g. 69e74056 -> Infinity), pure number strings (e.g. 129168 -> number), and single letters 
// (e.g. N -> false in YAML 1.1) would get completely ruined and crash the Rust type deserializer.
// The developer now does NOT need to remember to write single quotes around them in config.yml at all!
const data = yaml.load(rawYml, { schema: yaml.FAILSAFE_SCHEMA });

// Post-process settings: convert enable_aero_rover_fix back to a true Boolean and validate shared_textures
const DXGI_FORMAT_TO_CODE = {
    BC7_UNORM: '7u',
    BC7_UNORM_SRGB: '7s',
    BC3_UNORM: '3u',
    BC3_UNORM_SRGB: '3s',
    BC1_UNORM: '1u',
    BC1_UNORM_SRGB: '1s',
    BC5_UNORM: '5u',
    R8_UNORM: 'r8',
    R8G8_UNORM: 'rg8',
    R8G8B8A8_UNORM: 'u8',
    R8G8B8A8_UNORM_SRGB: 'u8s',
    B8G8R8A8_UNORM: 'b8',
    B8G8R8A8_UNORM_SRGB: 'b8s',
};
const VALID_FMT_CODES = new Set(Object.values(DXGI_FORMAT_TO_CODE));
const VALID_DH_RE = /^[0-9a-f]{16}:[a-z0-9_]+$/i;
const VALID_HEX16_RE = /^[0-9a-f]{16}$/i;

function normalizeDhEntry(raw, ctxLabel) {
    const s = String(raw === undefined || raw === null ? '' : raw).trim();
    const colonIdx = s.indexOf(':');
    if (colonIdx === -1) {
        throw new Error(`[dhash] ${ctxLabel}: invalid dh entry '${raw}'. Expected '<16hex>:<fmt_code>'.`);
    }
    const dhash = s.slice(0, colonIdx).trim().toLowerCase();
    const rawFmt = s.slice(colonIdx + 1).trim();
    if (!VALID_HEX16_RE.test(dhash)) {
        throw new Error(`[dhash] ${ctxLabel}: invalid 16-hex dhash '${dhash}' in '${raw}'.`);
    }
    let fmtCode;
    const rawFmtLower = rawFmt.toLowerCase();
    const rawFmtUpper = rawFmt.toUpperCase();
    if (VALID_FMT_CODES.has(rawFmtLower)) {
        fmtCode = rawFmtLower;
    } else if (Object.prototype.hasOwnProperty.call(DXGI_FORMAT_TO_CODE, rawFmtUpper)) {
        fmtCode = DXGI_FORMAT_TO_CODE[rawFmtUpper];
    } else if (/^[A-Z0-9_]+$/.test(rawFmtUpper) && rawFmtUpper.includes('_')) {
        // Unmapped full DXGI_FORMAT string is passed through verbatim.
        fmtCode = rawFmtUpper;
    } else {
        throw new Error(`[dhash] ${ctxLabel}: unrecognized format code '${rawFmt}' in '${raw}'.`);
    }
    if (!VALID_DH_RE.test(`${dhash}:${fmtCode}`)) {
        throw new Error(`[dhash] ${ctxLabel}: malformed dh entry '${dhash}:${fmtCode}'.`);
    }
    return `${dhash}:${fmtCode}`;
}

function normalizeDhField(rawDh, ctxLabel) {
    if (rawDh === undefined || rawDh === null) return undefined;
    if (Array.isArray(rawDh)) {
        const out = [];
        for (let i = 0; i < rawDh.length; i++) {
            const norm = normalizeDhEntry(rawDh[i], `${ctxLabel}[${i}]`);
            if (!out.includes(norm)) out.push(norm);
        }
        return out.length === 1 ? out[0] : out;
    }
    return normalizeDhEntry(rawDh, ctxLabel);
}

function normalizeSlotList(rawVal, ctxLabel) {
    const arr = Array.isArray(rawVal) ? rawVal : [rawVal];
    return arr.map((v) => {
        const n = Number(v);
        if (!Number.isInteger(n) || n < 0 || n > 127) {
            throw new Error(`[meta] ${ctxLabel}: invalid slot '${v}'. Expected integer 0..127.`);
        }
        return n;
    });
}

if (data && data.settings) {
    if (data.settings.enable_aero_rover_fix !== undefined) {
        data.settings.enable_aero_rover_fix = (data.settings.enable_aero_rover_fix === 'true');
    }
    if (data.settings.shared_textures && typeof data.settings.shared_textures === 'object') {
        for (const texHash of Object.keys(data.settings.shared_textures)) {
            const node = data.settings.shared_textures[texHash];
            if (!node || typeof node !== 'object') {
                throw new Error(`[shared_textures] ${texHash}: must be a mapping.`);
            }
            if (node.dh !== undefined) {
                node.dh = normalizeDhField(node.dh, `settings.shared_textures.${texHash}.dh`);
            }
            if (Array.isArray(node.replace)) {
                node.replace = node.replace.map((h) => String(h).trim().toLowerCase());
            }
        }
    }
}

// Post-process characters to heal the data structure: convert fields that MUST be numbers back to Number type
if (data && data.characters) {
    for (const charName in data.characters) {
        if (!Object.prototype.hasOwnProperty.call(data.characters, charName)) continue;
        const charConfig = data.characters[charName];
        if (!charConfig) continue;

        // 1. Convert meta.id / meta.slot / meta.binds back to Number and validate dh
        if (charConfig.textures) {
            for (const texHash in charConfig.textures) {
                if (!Object.prototype.hasOwnProperty.call(charConfig.textures, texHash)) continue;
                const texNode = charConfig.textures[texHash];
                if (!texNode || typeof texNode !== 'object') continue;

                if (texNode.dh !== undefined) {
                    texNode.dh = normalizeDhField(texNode.dh, `${charName}.textures.${texHash}.dh`);
                }

                if (texNode.meta) {
                    if (texNode.meta.id !== undefined) {
                        if (Array.isArray(texNode.meta.id)) {
                            texNode.meta.id = texNode.meta.id.map(Number);
                        } else {
                            texNode.meta.id = Number(texNode.meta.id);
                        }
                    }
                    if (texNode.meta.slot !== undefined) {
                        texNode.meta.slot = normalizeSlotList(
                            texNode.meta.slot,
                            `${charName}.textures.${texHash}.meta.slot`
                        );
                    }
                    if (texNode.meta.mc !== undefined) {
                        const mc = Number(texNode.meta.mc);
                        if (!Number.isFinite(mc) || mc <= 0 || mc > 1) {
                            throw new Error(
                                `[meta.mc] ${charName}.textures.${texHash}: invalid match_confidence '${texNode.meta.mc}'. Expected (0, 1].`
                            );
                        }
                        texNode.meta.mc = mc;
                    }
                    if (texNode.meta.no_dhash !== undefined) {
                        const raw = texNode.meta.no_dhash;
                        if (raw === true || raw === 'true') {
                            texNode.meta.no_dhash = true;
                        } else if (raw === false || raw === 'false') {
                            texNode.meta.no_dhash = false;
                        } else {
                            throw new Error(
                                `[meta.no_dhash] ${charName}.textures.${texHash}: invalid boolean '${raw}'.`
                            );
                        }
                    }
                    if (texNode.meta.legacy_slots !== undefined) {
                        texNode.meta.legacy_slots = normalizeSlotList(
                            texNode.meta.legacy_slots,
                            `${charName}.textures.${texHash}.meta.legacy_slots`
                        );
                    }
                    if (texNode.meta.state !== undefined) {
                        const st = String(texNode.meta.state).trim().toLowerCase();
                        if (!st) {
                            throw new Error(
                                `[meta.state] ${charName}.textures.${texHash}: state must be a non-empty string.`
                            );
                        }
                        texNode.meta.state = st;
                    }
                    if (texNode.meta.binds && typeof texNode.meta.binds === 'object') {
                        const normalizedBinds = {};
                        const bindCompIds = [];
                        for (const rawCompId of Object.keys(texNode.meta.binds)) {
                            const cid = Number(rawCompId);
                            if (!Number.isInteger(cid) || cid < 0) {
                                throw new Error(
                                    `[meta.binds] ${charName}.textures.${texHash}: invalid component id '${rawCompId}'.`
                                );
                            }
                            normalizedBinds[String(cid)] = normalizeSlotList(
                                texNode.meta.binds[rawCompId],
                                `${charName}.textures.${texHash}.meta.binds[${rawCompId}]`
                            );
                            bindCompIds.push(cid);
                        }
                        bindCompIds.sort((a, b) => a - b);
                        texNode.meta.binds = normalizedBinds;
                        if (texNode.meta.id === undefined && bindCompIds.length > 0) {
                            texNode.meta.id = bindCompIds.length === 1 ? bindCompIds[0] : bindCompIds;
                        }
                    }
                }
            }
        }

        // 2. Convert component_index back to Number
        if (Array.isArray(charConfig.vg_remaps)) {
            for (const vgRemap of charConfig.vg_remaps) {
                if (vgRemap && Array.isArray(vgRemap.component_remap)) {
                    for (const region of vgRemap.component_remap) {
                        if (region && region.component_index !== undefined) {
                            region.component_index = Number(region.component_index);
                        }
                    }
                }
            }
        }
        
        // 3. Convert shapekey_fix fields back to Number
        if (charConfig.shapekey_fix) {
            const sk = charConfig.shapekey_fix;
            if (sk.old_vertex_count !== undefined) sk.old_vertex_count = Number(sk.old_vertex_count);
            if (sk.new_vertex_count !== undefined) sk.new_vertex_count = Number(sk.new_vertex_count);
            if (sk.offset_stride !== undefined) sk.offset_stride = Number(sk.offset_stride);
            if (sk.custom_values_array !== undefined) sk.custom_values_array = Number(sk.custom_values_array);
            if (sk.mouth_open_channel !== undefined) sk.mouth_open_channel = Number(sk.mouth_open_channel);
            if (sk.modern_channel_shift && typeof sk.modern_channel_shift === 'object') {
                const mcs = sk.modern_channel_shift;
                if (mcs.from_channel !== undefined) mcs.from_channel = Number(mcs.from_channel);
                if (mcs.to_channel !== undefined) mcs.to_channel = Number(mcs.to_channel);
                if (mcs.delta !== undefined) mcs.delta = Number(mcs.delta);
            }
            if (Array.isArray(sk.face_partition_components)) {
                sk.face_partition_components = sk.face_partition_components.map(Number);
            }
        }

        // 4. Convert skip_components array elements back to Number
        if (Array.isArray(charConfig.skip_components)) {
            charConfig.skip_components = charConfig.skip_components.map(Number);
        }
        if (Array.isArray(charConfig.skip_overrides)) {
            charConfig.skip_overrides = charConfig.skip_overrides.map((h) => String(h).trim().toLowerCase());
        }

        // 5. Convert materialmap_adapt fields back to Number
        if (Array.isArray(charConfig.materialmap_adapt)) {
            for (const rule of charConfig.materialmap_adapt) {
                if (rule && rule.component_id !== undefined) {
                    rule.component_id = Number(rule.component_id);
                }
                if (rule && rule.clothing_value !== undefined) {
                    rule.clothing_value = Number(rule.clothing_value);
                }
                if (rule && rule.skin_value !== undefined) {
                    rule.skin_value = Number(rule.skin_value);
                }
            }
        }

        // 6. Convert hair_fix / rover_hair_fix fields back to Number
        const hf = charConfig.hair_fix || charConfig.rover_hair_fix;
        if (hf) {
            if (hf.vg_offset !== undefined) hf.vg_offset = Number(hf.vg_offset);
            if (hf.vg_count !== undefined) hf.vg_count = Number(hf.vg_count);
            if (hf.source_component !== undefined) hf.source_component = Number(hf.source_component);
            if (hf.target_component !== undefined) hf.target_component = Number(hf.target_component);
        }

        // 7. Convert aero_fix component_id back to Number
        if (charConfig.aero_fix && charConfig.aero_fix.component_id !== undefined) {
            charConfig.aero_fix.component_id = Number(charConfig.aero_fix.component_id);
        }
    }
}

// ZERO indentation whitespace for the absolute minimum production footprint
const outPath = path.join(__dirname, '../config.json');

// ─────────────────────────────────────────────────────────────────────────────
// slot_fix compilation: multi-epoch migration chain deriving closures
// and valid_epochs consumed by src-core.
// ─────────────────────────────────────────────────────────────────────────────
const SLOT_RE = /^(ps|vs|cs)-t([0-9]|[1-9][0-9]|1[0-2][0-7])$/;

function normalizeSlot(raw, ctxLabel) {
    const slot = String(raw === undefined || raw === null ? '' : raw).trim().toLowerCase();
    if (!SLOT_RE.test(slot)) {
        throw new Error(
            `[slot_fix] ${ctxLabel}: invalid resource slot '${raw}'. ` +
            `Expected lowercase 'ps-t<0..127>', 'vs-t<0..127>' or 'cs-t<0..127>'.`
        );
    }
    return slot;
}

function compileSlotFix(charName, charConfig) {
    const raw = charConfig.slot_fix;
    if (raw === undefined || raw === null) return null;
    if (typeof raw !== 'object') {
        throw new Error(`[slot_fix] ${charName}: 'slot_fix' must be a mapping.`);
    }

    const ruleId = String(raw.rule_id || `${charName.toLowerCase()}_slot_fix`).trim();
    if (!ruleId) throw new Error(`[slot_fix] ${charName}: 'rule_id' must not be empty.`);

    const stepsRaw = raw.steps;
    if (!Array.isArray(stepsRaw) || stepsRaw.length === 0) {
        throw new Error(`[slot_fix] ${charName}: 'steps' must be a non-empty array.`);
    }

    const totalSteps = stepsRaw.length;
    const normalizedSteps = [];

    for (let i = 0; i < totalSteps; i++) {
        const step = stepsRaw[i];
        if (!step || typeof step !== 'object') {
            throw new Error(`[slot_fix] ${charName}: step ${i} must be a mapping.`);
        }

        const stepRev = Number(String(step.rev === undefined ? '' : step.rev).trim());
        const expectedRev = i + 1;
        if (!Number.isInteger(stepRev) || stepRev !== expectedRev) {
            throw new Error(
                `[slot_fix] ${charName}: step ${i} 'rev' must be sequentially incrementing starting from 1 ` +
                `(expected ${expectedRev}, got '${step.rev}').`
            );
        }

        const rawMap = step.slot_map;
        if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) {
            throw new Error(`[slot_fix] ${charName}: step ${stepRev} 'slot_map' must be a non-empty mapping.`);
        }

        const slotMap = {};
        const seenSource = new Set();
        const seenTarget = new Map();

        for (const key of Object.keys(rawMap)) {
            const source = normalizeSlot(key, `${charName}.steps[${i}].slot_map key`);
            const target = normalizeSlot(rawMap[key], `${charName}.steps[${i}].slot_map['${key}']`);

            if (source === target) {
                throw new Error(
                    `[slot_fix] ${charName}: step ${stepRev} identity mapping '${source} -> ${target}' is not allowed.`
                );
            }
            if (seenSource.has(source)) {
                throw new Error(
                    `[slot_fix] ${charName}: step ${stepRev} duplicate source slot '${source}' in slot_map.`
                );
            }
            if (seenTarget.has(target)) {
                throw new Error(
                    `[slot_fix] ${charName}: step ${stepRev} slot_map is not injective — ` +
                    `'${seenTarget.get(target)}' and '${source}' both map to '${target}'.`
                );
            }

            seenSource.add(source);
            seenTarget.set(target, source);
            slotMap[source] = target;
        }

        if (Object.keys(slotMap).length === 0) {
            throw new Error(`[slot_fix] ${charName}: step ${stepRev} 'slot_map' must not be empty.`);
        }

        normalizedSteps.push({ rev: stepRev, slot_map: slotMap });
    }

    // Lineage tracing from epoch 0 to epoch K
    const lineages = [];
    for (let i = 0; i < totalSteps; i++) {
        const step = normalizedSteps[i];
        const map = step.slot_map;
        const currentEpoch = i + 1;
        const prevEpoch = i;

        const updatedLineages = new Set();
        for (const src of Object.keys(map)) {
            const dst = map[src];
            const existing = lineages.find((l) => l[prevEpoch] === src);
            if (existing) {
                existing.push(dst);
                updatedLineages.add(existing);
            } else {
                const newLineage = [];
                for (let e = 0; e <= prevEpoch; e++) {
                    newLineage.push(src);
                }
                newLineage.push(dst);
                lineages.push(newLineage);
                updatedLineages.add(newLineage);
            }
        }

        for (const l of lineages) {
            if (!updatedLineages.has(l)) {
                l.push(l[prevEpoch]);
            }
        }
    }

    // Validate injectivity across all epochs
    for (let e = 0; e <= totalSteps; e++) {
        const slotsAtE = lineages.map((l) => l[e]);
        const setAtE = new Set(slotsAtE);
        if (setAtE.size !== slotsAtE.length) {
            throw new Error(
                `[slot_fix] ${charName}: slot collision detected at epoch ${e}. Lineages collapsed onto same slot.`
            );
        }
    }

    // Compute closures for each epoch e in [0..K]: L(e) -> L(K) where L(e) != L(K)
    const closures = {};
    for (let e = 0; e <= totalSteps; e++) {
        closures[String(e)] = {};
        for (const l of lineages) {
            const slotAtE = l[e];
            const slotAtK = l[totalSteps];
            if (slotAtE !== slotAtK) {
                closures[String(e)][slotAtE] = slotAtK;
            }
        }
    }

    // Compute valid_epochs: inverted index of active slots L(e) -> [e1, e2, ...]
    const validEpochs = {};
    for (let e = 0; e <= totalSteps; e++) {
        for (const l of lineages) {
            const slot = l[e];
            if (!validEpochs[slot]) {
                validEpochs[slot] = [];
            }
            if (!validEpochs[slot].includes(e)) {
                validEpochs[slot].push(e);
            }
        }
    }
    for (const slot of Object.keys(validEpochs)) {
        validEpochs[slot].sort((a, b) => a - b);
    }

    // Anchors: explicit list wins, otherwise inherit main_hashes
    let anchors;
    if (raw.anchors !== undefined && raw.anchors !== null && String(raw.anchors).trim() !== '') {
        anchors = String(raw.anchors)
            .split(',')
            .map((s) => s.trim().toLowerCase())
            .filter((s) => s.length > 0);
    } else {
        anchors = [];
        const mainHashes = Array.isArray(charConfig.main_hashes) ? charConfig.main_hashes : [];
        for (const hr of mainHashes) {
            const olds = Array.isArray(hr.old) ? hr.old : (hr.old === undefined ? [] : [hr.old]);
            for (const h of olds) {
                const norm = String(h).trim().toLowerCase();
                if (norm && !anchors.includes(norm)) anchors.push(norm);
            }
            const nw = String(hr.new === undefined ? '' : hr.new).trim().toLowerCase();
            if (nw && !anchors.includes(nw)) anchors.push(nw);
        }
    }
    if (anchors.length === 0) {
        throw new Error(`[slot_fix] ${charName}: no anchors — set slot_fix.anchors or main_hashes.`);
    }

    const matchFirstIndex = [];
    if (raw.match_first_index !== undefined && raw.match_first_index !== null) {
        const rawMfi = String(raw.match_first_index)
            .split(',')
            .map((s) => s.trim())
            .filter((s) => s.length > 0);
        for (const v of rawMfi) matchFirstIndex.push(v);
    }

    return {
        rule_id: ruleId,
        character: charName,
        latest_rev: totalSteps,
        hashes: anchors,
        match_first_index: matchFirstIndex,
        closures: closures,
        valid_epochs: validEpochs,
    };
}

if (data && data.characters) {
    for (const charName in data.characters) {
        if (!Object.prototype.hasOwnProperty.call(data.characters, charName)) continue;
        const charConfig = data.characters[charName];
        if (!charConfig || typeof charConfig !== 'object') continue;
        const compiled = compileSlotFix(charName, charConfig);
        if (compiled) {
            charConfig.slot_fix = compiled;
        }
    }
}

fs.writeFileSync(outPath, JSON.stringify(data), 'utf8');
console.log('Successfully compiled config.yml into a minified, unified config.json!');



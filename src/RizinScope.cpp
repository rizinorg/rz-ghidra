// SPDX-FileCopyrightText: 2019-2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "RizinScope.h"
#include "RizinArchitecture.h"
#include "RizinTypeFactory.h"

#include <cctype>
#include <funcdata.hh>

#include <rz_core.h>

#include "RizinUtils.h"

using namespace ghidra;

RizinScope::RizinScope(RizinArchitecture *arch)
		: Scope(0, "", arch, this),
		  arch(arch),
		  cache(new ScopeInternal(0, "rizin-internal", arch, this)),
		  next_id(new uint8)
{
	*next_id = 1;
}

RizinScope::~RizinScope()
{
	delete cache;
}

Scope *RizinScope::buildSubScope(uint8 id, const string &nm)
{
	return new ScopeInternal(id, nm, arch);
}

static std::string hex(ut64 v)
{
	std::stringstream ss;
	ss << "0x" << std::hex << v;
	return ss.str();
}

/**
 * \brief Check whether \p name identifies a known non-returning Go runtime or stdlib function.
 *
 * Strips optional Rizin symbol prefixes (`sym.go.`, `sym.`, and Mach-O leading `_`),
 * excludes closures and defer wrappers, and matches known Go runtime panic/throw/exit
 * entry points rather than an open `runtime.panic*` wildcard so data globals
 * (`runtime.panicking`, `runtime.paniclk`, `runtime.panicnil`) and returning helpers
 * (`runtime.panicCheck1`, `runtime.panicCheck2`) are excluded.
 *
 * \param name Symbol or flag name to inspect
 * \return true if \p name is a known non-returning Go function
 */
static bool isGolangNoReturnSymbol(const char *name)
{
	if (!name || !*name) {
		return false;
	}
	if (!strncmp(name, "sym.go.", 7)) {
		name += 7;
	} else if (!strncmp(name, "sym.", 4)) {
		name += 4;
	}
	if (*name == '_') {
		name++;
	}
	if (name[0] != 'r' && name[0] != 'o' && name[0] != 's') {
		return false;
	}
	if (strstr(name, ".func") || strstr(name, ".deferwrap")) {
		return false;
	}

	static const char *const noreturn_prefixes[] = {
		"runtime.goPanic",
		"runtime.panicIndex",
		"runtime.panicSlice",
		"runtime.panicBounds",
		"runtime.panicExtend",
		"runtime.panicunsafe",
		"runtime.panicMakeslice",
	};
	for (const char *pfx : noreturn_prefixes) {
		if (!strncmp(name, pfx, strlen(pfx))) {
			return true;
		}
	}

	static const char *const noreturn_syms[] = {
		"runtime.gopanic",
		"runtime.panicdottypeE",
		"runtime.panicdottypeI",
		"runtime.panicmem",
		"runtime.panicmemAddr",
		"runtime.panicshift",
		"runtime.panicdivide",
		"runtime.panicoverflow",
		"runtime.panicfloat",
		"runtime.panicwrap",
		"runtime.panicnildottype",
		"runtime.panicrangestate",
		"runtime.throw",
		"runtime.fatalthrow",
		"runtime.fatal",
		"runtime.fatalpanic",
		"runtime.exit",
		"os.Exit",
		"syscall.Exit",
	};
	for (const char *sym : noreturn_syms) {
		size_t len = strlen(sym);
		if (!strncmp(name, sym, len) &&
		    (name[len] == '\0' || !strcmp(name + len, ".abi0") ||
		     !strcmp(name + len, ".abiinternal"))) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Check whether \p name has a non-function Go data or metadata symbol prefix.
 *
 * Excludes Go interface tables, string/func metadata, build IDs, compile-unit info,
 * typelink tables, and reflect type descriptors while permitting compiler-generated
 * `type..eq.` / `type..hash.` / `type:.eq.` / `type:.hash.` functions.
 *
 * \param name Flag name to inspect
 * \return true if \p name identifies non-function Go data or metadata
 */
static bool isGolangNonFunctionSymbol(const char *name)
{
	if (!name) {
		return false;
	}
	if (!strncmp(name, "sym.", 4)) {
		name += 4;
	}
	if (*name == '_') {
		name++;
	}
	static const char *const non_func_prefixes[] = {
		"go.itab.",
		"go:itab.",
		"go.string.",
		"go:string.",
		"go.func.",
		"go:func.",
		"go.buildid",
		"go:buildid",
		"go.cuinfo.",
		"go:cuinfo.",
		"go.typelink",
		"go:typelink",
	};
	for (const char *pfx : non_func_prefixes) {
		if (!strncmp(name, pfx, strlen(pfx))) {
			return true;
		}
	}
	if (!strncmp(name, "type.", 5) || !strncmp(name, "type:", 5)) {
		return strncmp(name + 5, ".eq.", 4) != 0 && strncmp(name + 5, ".hash.", 6) != 0;
	}
	return false;
}

/**
 * \brief Check whether \p offset lies in an executable IO map.
 *
 * \param io RzIO instance to query
 * \param offset Virtual address when `io->va` is enabled, otherwise physical offset
 * \return true if a mapped region covers \p offset and has `RZ_PERM_X`
 */
static bool isExecutableOffset(RzIO *io, ut64 offset)
{
	if (!io) {
		return false;
	}
	RzIOMap *map = io->va ? rz_io_map_get(io, offset) : rz_io_map_get_paddr(io, offset);
	return map && (map->perm & RZ_PERM_X);
}

/**
 * \brief Check whether \p name ends with the Go `.abi0` assembly wrapper suffix.
 *
 * \param name Symbol or flag name to inspect
 * \return true if \p name ends with `.abi0`
 */
static bool hasAbi0Suffix(const char *name)
{
	if (!name) {
		return false;
	}
	size_t len = strlen(name);
	return len > 5 && !strcmp(name + len - 5, ".abi0");
}

/**
 * \brief Check whether \p name matches Rizin's auto-generated stack arg pattern (`arg_<hex>h`).
 *
 * \param name Variable name to inspect
 * \return true if \p name has the form `arg_<hex>h`
 */
static bool isAutoStackArgName(const char *name)
{
	if (!name || strncmp(name, "arg_", 4) != 0) {
		return false;
	}
	const char *p = name + 4;
	if (!std::isxdigit(static_cast<unsigned char>(*p))) {
		return false;
	}
	while (std::isxdigit(static_cast<unsigned char>(*p))) {
		p++;
	}
	return p[0] == 'h' && p[1] == '\0';
}

/**
 * \brief Check whether the earliest recorded access to \p var is a pure write.
 *
 * Go ABIInternal register spill slots are written by the callee (in the prologue or
 * `morestack` stub) before being read, whereas overflow stack arguments are read first.
 *
 * \param var Stack variable whose offset-ordered access vector is inspected
 * \return true if \p var has at least one access and the earliest is write-only
 */
static bool isWrittenBeforeRead(RzAnalysisVar *var)
{
	if (!var || rz_vector_empty(&var->accesses)) {
		return false;
	}
	const auto *first = static_cast<const RzAnalysisVarAccess *>(
		rz_vector_index_ptr(&var->accesses, 0));
	return first &&
	       (first->type & RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE) &&
	       !(first->type & RZ_ANALYSIS_VAR_ACCESS_TYPE_READ);
}

/**
 * \brief Find the index of the first trial in \p params overlapping \p addr of size \p sz.
 *
 * Works around Ghidra's `ParamActive::whichTrial()`, which returns `-1` on the first
 * non-overlapping entry whenever `sz <= 1` instead of scanning remaining trials.
 *
 * \param params Active parameter trials container
 * \param addr Storage address of the candidate argument
 * \param sz Size in bytes of the candidate argument
 * \return Matching trial index, or `-1` if no trial overlaps \p addr
 */
static int4 findParamTrialIndex(ParamActive &params, const Address &addr, int4 sz)
{
	int4 idx = params.whichTrial(addr, sz);
	if (idx >= 0 || sz > 1) {
		return idx;
	}
	for (int4 i = 0; i < params.getNumTrials(); i++) {
		const ParamTrial &trial = params.getTrial(i);
		if (addr.overlap(0, trial.getAddress(), trial.getSize()) >= 0) {
			return i;
		}
	}
	return -1;
}

static Element *child(Element *el, const std::string &name, const std::map<std::string, std::string> &attrs = {})
{
	auto child = new Element(el);
	child->setName(name);
	el->addChild(child);
	for(const auto &attr : attrs)
		child->addAttribute(attr.first, attr.second);
	return child;
}

static Element *childAddr(Element *el, const std::string &name, const Address &addr)
{
	return child(el, name, {
		{ "space", addr.getSpace()->getName() },
		{ "offset", hex(addr.getOffset()) }
	});
}

static Element *childType(Element *el, Datatype *type)
{
	auto pointer = dynamic_cast<TypePointer *>(type);
	if(pointer)
	{
		Element *r = child(el, "type", {
				{ "name", type->getName() },
				{ "size", to_string(pointer->getSize()) },
				{ "metatype", "ptr" }
		});
		childType(r, pointer->getPtrTo());
		return r;
	}

	auto array = dynamic_cast<TypeArray *>(type);
	if(array)
	{
		Element *r = child(el, "type", {
				{ "name", "" },
				{ "size", to_string(array->getSize()) },
				{ "arraysize", to_string(array->numElements()) },
				{ "metatype", "array" }
		});
		childType(r, array->getBase());
		return nullptr;
	}

	return child(el, "typeref", {
			{ "name", type->getName() },
			{ "id", hex(type->getId()) }
	});
}

static std::string to_string(const char *str)
{
	return std::string(str ? str : "(null)");
}

FunctionSymbol *RizinScope::registerFunction(RzAnalysisFunction *fcn) const
{
	RzCoreLock core(arch->getCore());

	const std::string rizinArch(rz_config_get(core->config, "asm.arch"));

	// We use xml here, because the public interface for Functions
	// doesn't let us set up the scope parenting as we need it :-(

	Document doc;
	doc.setName("mapsym");

	if (fcn->bits == 16 && !rizinArch.compare("arm")) {
		ContextDatabase * cdb = arch->getContextDatabase();
		cdb->setVariable("TMode", Address(arch->getDefaultCodeSpace(), fcn->addr), 1);
	}

	const char *fcn_name = fcn->name;
	if (core->flags->realnames) {
		const RzList *flags = rz_flag_get_list(core->flags, fcn->addr);
		if(flags)
		{
			RzListIter *iter;
			void *pos;
			rz_list_foreach(flags, iter, pos)
			{
				auto flag = reinterpret_cast<RzFlagItem *>(pos);
				if(flag->space && flag->space->name && !strcmp(flag->space->name, RZ_FLAGS_FS_SECTIONS))
					continue;
				if(!strcmp(flag->name, fcn->name) && flag->realname && *flag->realname)
				{
					fcn_name = flag->realname;
					break;
				}
			}
		}
	}

	auto functionElement = child(&doc, "function", {
			{ "name", fcn_name },
			{ "size", "1" },
			{ "id", hex(makeId()) }
	});

	childAddr(functionElement, "addr", Address(arch->getDefaultCodeSpace(), fcn->addr));

	auto localDbElement = child(functionElement, "localdb", {
			{ "lock", "false" },
			{ "main", "stack" }
	});

	auto scopeElement = child(localDbElement, "scope", {
			{ "name", fcn_name }
	});

	auto parentElement = child(scopeElement, "parent", {
			{"id", hex(uniqueId)}
	});
	child(parentElement, "val");
	child(scopeElement, "rangelist");

	auto symbollistElement = child(scopeElement, "symbollist");

	ProtoModel *proto = fcn->cc ? arch->protoModelFromRizinCC(fcn->cc) : nullptr;
	if(!proto)
	{
		if(fcn->cc)
			arch->addWarning("Matching calling convention " + to_string(fcn->cc) + " of function " + to_string(fcn_name) + " failed, args may be inaccurate.");
		else
			arch->addWarning("Function " + to_string(fcn_name) + " has no calling convention set, args may be inaccurate.");
	}

	RangeList varRanges; // to check for overlaps
	auto stackSpace = arch->getStackSpace();

	auto addrForVar = [&](RzAnalysisVar *var, bool warn_on_fail) {
		switch(var->storage.type)
		{
			case RZ_ANALYSIS_VAR_STORAGE_STACK:
			{
				uintb off;
				st64 delta = var->storage.stack_off;
				if(delta >= 0)
					off = delta;
				else
					off = stackSpace->getHighest() + delta + 1;
				return Address(stackSpace, off);
			}
			case RZ_ANALYSIS_VAR_STORAGE_REG:
			{
				auto ret = arch->registerAddressFromRizinReg(var->storage.reg);
				if(ret.isInvalid() && warn_on_fail)
					arch->addWarning("Failed to match register " + to_string(var->name) + " for arg " + to_string(var->name));
				return ret;
			}
			default:
				if(warn_on_fail)
					arch->addWarning("Failed to get address for var " + to_string(var->name));
				return Address();
		}
	};

	std::map<RzAnalysisVar *, Datatype *> var_types;

	const bool isGolangRegAbi = fcn->cc && !strcmp(fcn->cc, "golang") &&
		rz_analysis_cc_max_arg(core->analysis, fcn->cc) > 0;
	bool fcnHasStackWriteAccesses = false;
	if (isGolangRegAbi) {
		rz_pvector_foreach_cpp<RzAnalysisVar>(&fcn->vars, [&](RzAnalysisVar *var) {
			if (var->storage.type != RZ_ANALYSIS_VAR_STORAGE_STACK) {
				return true;
			}
			void *acc_it;
			rz_vector_foreach (&var->accesses, acc_it) {
				auto *acc = static_cast<RzAnalysisVarAccess *>(acc_it);
				if (acc->type & RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE) {
					fcnHasStackWriteAccesses = true;
					return false;
				}
			}
			return true;
		});
	}
	auto isEffectiveArg = [&](RzAnalysisVar *var) {
		if (!rz_analysis_var_is_arg(var)) {
			return false;
		}
		// In Go ABIInternal ("golang" with register args), caller-reserved
		// register spill slots at [entry_sp + 8..] are auto-detected as stack
		// arguments (arg_<hex>h) with RZ_ANALYSIS_VAR_ORIGIN_NONE.
		// Note: RzAnalysisVarOriginKind only distinguishes NONE vs DWARF, so
		// user-defined afvs/afs stack arguments also have ORIGIN_NONE (with
		// empty accesses or a custom name). Keep DWARF args, user-defined
		// afvs/afs args, frameless leaf overflow stack args (no stack frame
		// to spill registers), and framed overflow stack args read before written.
		if (isGolangRegAbi &&
		    var->storage.type == RZ_ANALYSIS_VAR_STORAGE_STACK &&
		    var->origin.kind == RZ_ANALYSIS_VAR_ORIGIN_NONE &&
		    !rz_vector_empty(&var->accesses) &&
		    isAutoStackArgName(var->name)) {
			if ((!fcnHasStackWriteAccesses && fcn->maxstack > 0) || isWrittenBeforeRead(var)) {
				return false;
			}
		}
		return true;
	};

	ParamActive params(false);

	rz_pvector_foreach_cpp<RzAnalysisVar>(&fcn->vars, [&](RzAnalysisVar *var) {
		std::string typeError;
		Datatype *type = var->type ? arch->getTypeFactory()->fromRzType(var->type, &typeError) : nullptr;
		if(!type)
		{
			char *tstr = rz_type_as_string(rz_analysis_get_type_db(core->analysis), var->type);
			arch->addWarning("Failed to match type " + to_string(tstr ? tstr : "?") + " for variable " + to_string(var->name) + " to Decompiler type: " + typeError);
			rz_mem_free(tstr);
			type = arch->types->getBase(rz_asm_get_bits(core->rasm) / 8, TYPE_UNKNOWN);
			if(!type)
				return true;
		}
		if(type->getSize() < 1)
		{
			arch->addWarning("Type " + type->getName() + " of variable " + to_string(var->name) + " has size 0");
			return true;
		}
		var_types[var] = type;

		if(!isEffectiveArg(var))
			return true;
		auto addr = addrForVar(var, true);
		if(addr.isInvalid())
			return true;
		params.registerTrial(addr, type->getSize());
		int4 i = findParamTrialIndex(params, addr, type->getSize());
		if (i >= 0) {
			params.getTrial(i).markActive();
			params.getTrial(i).markUsed();
		}
		return true;
	});

	if(proto)
		proto->deriveInputMap(&params);

	auto childRegRange = [&](Element *e) {
		// For reg args, add a range just before the function
		// This prevents the arg to be assigned as a local variable in the decompiled function,
		// which can make the code confusing to read.
		// (Ghidra does the same)
		Address rangeAddr(arch->getDefaultCodeSpace(), fcn->addr > 0 ? fcn->addr - 1 : 0);
		child(e, "range", {
				{ "space", rangeAddr.getSpace()->getName() },
				{ "first", hex(rangeAddr.getOffset()) },
				{ "last", hex(rangeAddr.getOffset()) }
		});
	};

	std::vector<Element *> argsByIndex;
	std::vector<std::pair<RzAnalysisVar *, Address>> deferredUnlockedVars;

	rz_pvector_foreach_cpp<RzAnalysisVar>(&fcn->vars, [&](RzAnalysisVar *var) {
		auto type_it = var_types.find(var);
		if(type_it == var_types.end())
			return true;
		Datatype *type = type_it->second;

		const bool isArg = isEffectiveArg(var);
		auto addr = addrForVar(var, isArg /* Already emitted this warning before */);
		if(addr.isInvalid())
			return true;

		uintb last = addr.getOffset();
		if(type->getSize() > 0)
			last += type->getSize() - 1;
		if(last < addr.getOffset())
		{
			arch->addWarning("Variable " + to_string(var->name) + " extends beyond the stackframe. Try changing its type to something smaller.");
			return true;
		}
		bool overlap = false;
		for(const auto &range : varRanges)
		{
			if(range.getSpace() != addr.getSpace())
				continue;
			if(range.getFirst() > last)
				continue;
			if(range.getLast() < addr.getOffset())
				continue;
			overlap = true;
			break;
		}

		if(overlap)
		{
			arch->addWarning("Detected overlap for variable " + to_string(var->name));

			// Can't have args with typelock=false, otherwise the Decompiler segfaults
			if (isArg) {
				return true;
			}

			// Do not insert overlapping unlocked locals into varRanges or emit
			// overlapping <mapsym> entries; defer them as 1-byte name
			// recommendations at uncovered start addresses so ScopeLocal's
			// rangemap stays disjoint during collectNameRecs().
			deferredUnlockedVars.emplace_back(var, addr);
			return true;
		}

		int4 paramIndex = -1;
		if(isArg)
		{
			if(proto && !proto->possibleInputParam(addr, type->getSize()))
			{
				// Prevent segfaults in the Decompiler
				arch->addWarning("Removing arg " + to_string(var->name) + " because it doesn't fit into ProtoModel");
				return true;
			}

			int4 paramTrialIndex = findParamTrialIndex(params, addr, type->getSize());
			if(paramTrialIndex < 0)
			{
				arch->addWarning("Failed to determine arg index of " + to_string(var->name));
				return true;
			}

			paramIndex = 0;
			for(int4 i = 0; i < paramTrialIndex; i++)
			{
				if(!params.getTrial(i).isUsed())
					continue;
				paramIndex++;
			}
		}

		varRanges.insertRange(addr.getSpace(), addr.getOffset(), last);

		auto mapsymElement = child(symbollistElement, "mapsym");
		auto symbolElement = child(mapsymElement, "symbol", {
				{ "name", var->name },
				{ "typelock", "true" },
				{ "namelock", "true" },
				{ "readonly", "false" },
				{ "cat", isArg ? "0" : "-1" }
		});

		if(isArg)
		{
			if(argsByIndex.size() < paramIndex + 1)
				argsByIndex.resize(paramIndex + 1, nullptr);

			argsByIndex[paramIndex] = symbolElement;

			symbolElement->addAttribute("index", to_string(paramIndex < 0 ? 0 : paramIndex));
		}

		childType(symbolElement, type);
		childAddr(mapsymElement, "addr", addr);

		auto rangelist = child(mapsymElement, "rangelist");
		if(isArg && var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG)
			childRegRange(rangelist);
		return true;
	});

	// Add placeholder args in gaps
	for(size_t i=0; i<argsByIndex.size(); i++)
	{
		if(argsByIndex[i])
			continue;

		auto trial = params.getTrial(i);

		Datatype *type = arch->types->getBase(trial.getSize(), TYPE_UNKNOWN);
		if(!type)
			continue;

		auto mapsymElement = child(symbollistElement, "mapsym");
		auto symbolElement = child(mapsymElement, "symbol", {
				{ "name", "placeholder_" + to_string(i) },
				{ "typelock", "true" },
				{ "namelock", "true" },
				{ "readonly", "false" },
				{ "cat", "0" },
				{ "index", to_string(i) }
		});

		const Address &trialAddr = trial.getAddress();
		if(!trialAddr.isInvalid() && trial.getSize() > 0 && trialAddr.getOffset() + trial.getSize() - 1 >= trialAddr.getOffset())
			varRanges.insertRange(trialAddr.getSpace(), trialAddr.getOffset(), trialAddr.getOffset() + trial.getSize() - 1);

		childAddr(mapsymElement, "addr", trialAddr);
		childType(symbolElement, type);

		auto rangelist = child(mapsymElement, "rangelist");
		if(trialAddr.getSpace() != arch->translate->getStackSpace())
			childRegRange(rangelist);
	}

	if(!deferredUnlockedVars.empty())
	{
		Datatype *byteType = arch->types->getBase(1, TYPE_UNKNOWN);
		if(byteType)
		{
			for(const auto &entry : deferredUnlockedVars)
			{
				const Address &addr = entry.second;
				if(varRanges.inRange(addr, 1))
					continue;
				varRanges.insertRange(addr.getSpace(), addr.getOffset(), addr.getOffset());

				auto mapsymElement = child(symbollistElement, "mapsym");
				auto symbolElement = child(mapsymElement, "symbol", {
						{ "name", entry.first->name },
						{ "typelock", "false" },
						{ "namelock", "true" },
						{ "readonly", "false" },
						{ "cat", "-1" }
				});
				childType(symbolElement, byteType);
				childAddr(mapsymElement, "addr", addr);
				child(mapsymElement, "rangelist");
			}
		}
	}

	int4 extraPop = proto ? proto->getExtraPop() : arch->translate->getDefaultSize();
	if(extraPop == ProtoModel::extrapop_unknown)
		extraPop = arch->translate->getDefaultSize();
	const bool isNoReturn = fcn->is_noreturn ||
		(((fcn->name && !strncmp(fcn->name, "sym.go.", 7)) ||
		  (fcn->cc && !strncmp(fcn->cc, "golang", 6))) &&
		 isGolangNoReturnSymbol(fcn->name));
	auto prototypeElement = child(functionElement, "prototype", {
			{ "extrapop", to_string(extraPop) },
			{ "model", proto ? proto->getName() : "unknown" },
			{ "noreturn", isNoReturn ? "true" : "false" }
	});

	Address returnAddr(arch->getSpaceByName("register"), 0);
	bool returnFound = false;
	if(proto)
	{
		for(auto it=proto->effectBegin(); it!=proto->effectEnd(); it++)
		{
			if(it->getType() == EffectRecord::return_address)
			{
				returnAddr = it->getAddress();
				returnFound = true;
				break;
			}
		}
		//if(!returnFound)
		//	arch->addWarning("Failed to find return address in ProtoModel");
	}
	// TODO: should we try to get the return address from rizin's cc?

	auto returnsymElement = child(prototypeElement, "returnsym");
	childAddr(returnsymElement, "addr", returnAddr);

	child(returnsymElement, "typeref", {
			{ "name", "undefined" }
	});

	child(&doc, "addr", {
			{ "space", arch->getDefaultCodeSpace()->getName() },
			{ "offset", hex(fcn->addr) }
	});

	child(&doc, "rangelist");

	XmlDecode dec(arch, &doc);
	auto sym = cache->addMapSym(dec);
	return dynamic_cast<FunctionSymbol *>(sym);
}

FunctionSymbol *RizinScope::registerRelocTarget(RzBinReloc *reloc) const
{
	RzCoreLock core(arch->getCore());
	if(!reloc->import || !reloc->import->name)
		return nullptr;
	return cache->addFunction(Address(arch->getDefaultCodeSpace(), reloc->target_vaddr), reloc->import->name);
}

Symbol *RizinScope::registerFlag(RzFlagItem *flag) const
{
	RzCoreLock core(arch->getCore());

	if (flag->space && flag->space->name &&
	    !strcmp(flag->space->name, RZ_FLAGS_FS_SYMBOLS) && flag->name) {
		const char *default_cc = rz_analysis_cc_default(core->analysis);
		const bool is_go_cc = default_cc && !strncmp(default_cc, "golang", 6);
		const bool is_go_sym = !strncmp(flag->name, "sym.go.", 7) ||
			(!strncmp(flag->name, "sym.", 4) && is_go_cc);
		if (is_go_sym && !isGolangNonFunctionSymbol(flag->name) &&
		    !isGolangNonFunctionSymbol(flag->realname) &&
		    isExecutableOffset(core->io, flag->offset)) {
			const char *name = (core->flags->realnames && flag->realname)
				? flag->realname
				: flag->name;
			Address addr(arch->getDefaultCodeSpace(), flag->offset);
			FunctionSymbol *fsym = cache->addFunction(addr, name);
			if (fsym) {
				FuncProto &fproto = fsym->getFunction()->getFuncProto();
				ProtoModel *proto = nullptr;
				if (hasAbi0Suffix(flag->name) || hasAbi0Suffix(flag->realname)) {
					proto = arch->protoModelFromRizinCC("golang_abi0");
				} else if (is_go_cc) {
					proto = arch->protoModelFromRizinCC(default_cc);
				}
				if (proto) {
					fproto.setModel(proto);
				}
				if (rz_analysis_noreturn_at(core->analysis, flag->offset) ||
				    isGolangNoReturnSymbol(flag->name) ||
				    isGolangNoReturnSymbol(flag->realname)) {
					fproto.setNoReturn(true);
				}
			}
			return fsym;
		}
	}

	uint4 attr = Varnode::namelock | Varnode::typelock;
	Datatype *type = nullptr;
	if(flag->space && !strcmp(flag->space->name, RZ_FLAGS_FS_STRINGS))
	{
		RzBinString *str = nullptr;
		RzListIter *iter;
		void *pos;
		rz_list_foreach(core->bin->binfiles, iter, pos)
		{
			auto bf = reinterpret_cast<RzBinFile *>(pos);
			if(!bf->o)
				continue;
			str = rz_bin_object_get_string_at(bf->o, flag->offset, true);
		}
		Datatype *ptype;
		const char *tn = "char";
		if(str)
		{
			switch(str->type)
			{
				case RZ_STRING_ENC_UTF16LE:
				case RZ_STRING_ENC_UTF16BE:
					tn = "char16_t";
					break;
				case RZ_STRING_ENC_UTF32LE:
				case RZ_STRING_ENC_UTF32BE:
					tn = "char32_t";
					break;
				default:
					break;
			}
		}
		ptype = arch->types->findByName(tn);
		int4 sz = static_cast<int4>(flag->size) / ptype->getSize();
		if(!sz && str) // Zero string length is an error
			sz = str->length;
		if(!sz)
			sz = 1; // The decompiler will figure out the length to display
		type = arch->types->getTypeArray(sz, ptype);
		attr |= Varnode::readonly;
	}

	// TODO: more types

	if(!type)
	{
		type = arch->types->getTypeCode();
	}

	// Check whether flags should be displayed by their real name
	const char *name = (core->flags->realnames && flag->realname) ? flag->realname : flag->name;
	SymbolEntry *entry = cache->addSymbol(name, type, Address(arch->getDefaultCodeSpace(), flag->offset), Address());
	if(!entry)
		return nullptr;

	auto symbol = entry->getSymbol();
	cache->setAttribute(symbol, attr);

	return symbol;
}

Symbol *RizinScope::registerGlobalVar(RzAnalysisVarGlobal *glob) const
{
	RzCoreLock core(arch->getCore());
	uint4 attr = Varnode::namelock | Varnode::typelock;
	if (!glob->type)
		return nullptr;
	std::string terr;
	Datatype *type = arch->getTypeFactory()->fromRzType(glob->type, &terr);
	if(!type)
	{
		arch->addWarning(std::string("Failed to create type for global variable ") + glob->name + ": " + terr);
		return nullptr;
	}
	SymbolEntry *entry = cache->addSymbol(glob->name, type, Address(arch->getDefaultCodeSpace(), glob->addr), Address());
	if(!entry)
		return nullptr;
	auto symbol = entry->getSymbol();
	cache->setAttribute(symbol, attr);
	return symbol;
}

Symbol *RizinScope::queryRizinAbsolute(ut64 addr, bool contain) const
{
	RzCoreLock core(arch->getCore());

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, addr);
#if 0
	// This can cause functions to be registered twice (hello-arm test)
	if(!fcn && contain)
	{
		RzList *fcns = rz_analysis_get_functions_in(core->analysis, addr);
		if(!rz_list_empty(fcns))
			fcn = reinterpret_cast<RzAnalysisFunction *>(rz_list_first_val(fcns));
		rz_list_free(fcns);
	}
#endif
	if(fcn)
		return registerFunction(fcn);

	RzAnalysisVarGlobal *glob;
	if(contain)
		glob = rz_analysis_var_global_get_byaddr_in(core->analysis, addr);
	else
		glob = rz_analysis_var_global_get_byaddr_at(core->analysis, addr);
	if(glob)
		return registerGlobalVar(glob);

	RzBinReloc *reloc = rz_core_get_reloc_to(core, addr);
	if(reloc && reloc->import)
	{
		auto rsym = registerRelocTarget(reloc);
		if(rsym)
			return rsym;
	}

	// TODO: register more things

	// TODO: correctly handle contain for flags
	const RzList *flags = rz_flag_get_list(core->flags, addr);
	if(flags)
	{
		RzListIter *iter;
		void *pos;
		rz_list_foreach(flags, iter, pos)
		{
			auto flag = reinterpret_cast<RzFlagItem *>(pos);
			if(flag->space && flag->space->name && !strcmp(flag->space->name, RZ_FLAGS_FS_SECTIONS))
				continue;
			return registerFlag(flag);
		}
	}
	return nullptr;
}


Symbol *RizinScope::queryRizin(const Address &addr, bool contain) const
{
	if(addr.getSpace() == arch->getDefaultCodeSpace() || addr.getSpace() == arch->getDefaultDataSpace())
		return queryRizinAbsolute(addr.getOffset(), contain);
	return nullptr;
}

LabSymbol *RizinScope::queryRizinFunctionLabel(const Address &addr) const
{
	RzCoreLock core(arch->getCore());

	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, addr.getOffset(), RZ_ANALYSIS_FCN_TYPE_NULL);
	if(!fcn)
		return nullptr;

	const char *label = rz_analysis_function_get_label_at(fcn, addr.getOffset());
	if(!label)
		return nullptr;

	return cache->addCodeLabel(addr, label);
}

SymbolEntry *RizinScope::findAddr(const Address &addr, const Address &usepoint) const
{
	SymbolEntry *entry = cache->findAddr(addr,usepoint);
	if(entry)
		return entry->getAddr() == addr ? entry : nullptr;

	entry = cache->findContainer(addr, 1, Address());
	if(entry) // Address is already queried, but symbol doesn't start at our address
		return nullptr;

	Symbol *sym = queryRizin(addr, false);
	entry = sym ? sym->getMapEntry(addr) : nullptr;

	return (entry && entry->getAddr() == addr) ? entry : nullptr;
}

SymbolEntry *RizinScope::findContainer(const Address &addr, int4 size, const Address &usepoint) const
{
	SymbolEntry *entry = cache->findClosestFit(addr, size, usepoint);

	if(!entry)
	{
		Symbol *sym = queryRizin(addr, true);
		entry = sym ? sym->getMapEntry(addr) : nullptr;
	}

	if(entry)
	{
		// Entry contains addr, does it contain addr+size
		uintb last = entry->getAddr().getOffset() + entry->getSize() - 1;
		if (last < addr.getOffset() + size - 1)
			return nullptr;
	}

	return entry;
}

Funcdata *RizinScope::findFunction(const Address &addr) const
{
	Funcdata *fd = cache->findFunction(addr);
	if(fd)
		return fd;

	// Check if this address has already been queried,
	// (returning a symbol other than a function_symbol)
	if(cache->findContainer(addr, 1, Address()))
		return nullptr;

	FunctionSymbol *sym;
	sym = dynamic_cast<FunctionSymbol *>(queryRizin(addr, false));
	if(sym)
		return sym->getFunction();

	return nullptr;
}

ExternRefSymbol *RizinScope::findExternalRef(const Address &addr) const
{
	ExternRefSymbol *sym = cache->findExternalRef(addr);
	if(sym)
		return sym;

	// Check if this address has already been queried,
	// (returning a symbol other than an external ref symbol)
	if(cache->findContainer(addr, 1, Address()))
		return nullptr;

	return dynamic_cast<ExternRefSymbol *>(queryRizin(addr, false));
}

LabSymbol *RizinScope::findCodeLabel(const Address &addr) const
{
	LabSymbol *sym = cache->findCodeLabel(addr);
	if(sym)
		return sym;

	// Check if this address has already been queried,
	// (returning a symbol other than a code label)
	SymbolEntry *entry = cache->findAddr(addr, Address());
	if(entry)
		return nullptr;

	return queryRizinFunctionLabel(addr);
}

Funcdata *RizinScope::resolveExternalRefFunction(ExternRefSymbol *sym) const
{
	return queryFunction(sym->getRefAddr());
}

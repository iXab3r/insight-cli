import type {OptionDefinition} from '@eyeauras/cli-factory';

/** What GhidraMCP does with a parameter, where its name alone does not say (agents guessed wrong values). */
export const parameterHelp:Record<string,Record<string,string>>={
  '/find_functions':{name_pattern:'Case-sensitive substring of the function name (FUN_1400 matches default names); --regex true for a regular expression',
    regex:'true: --name-pattern is a regular expression',sort_by:'address, name or xref_count',min_xrefs:'Only functions with at least this many references',
    max_xrefs:'Only functions with at most this many references',has_custom_name:'true: names other than the default FUN_ ones (agents\' names, but also entry and names from imports and analysis); false: only FUN_ names',
    is_thunk:'true: only thunks; false: no thunks',is_external:'true: only external (imported) functions',calling_convention:'Only this calling convention',tag:'Only functions with this tag'},
  '/list_program_items':{kind:'imports, exports, segments, namespaces, classes, methods, external_locations or data_items'},
  '/get_full_call_graph':{format:'edges (caller -> callee pairs as name@address; imports as DLL::name@EXTERNAL:n)',limit:'Maximum edges (default 1000); a full graph may be larger'},
  '/get_functions':{function:'One function: name or address',functions:'1-20 functions, comma separated: names or addresses',
    fields:'Comma-separated fields, e.g. entry_point,signature,decompiled_code,callees,callers',include_disasm:'true: add the disassembly'},
  '/get_xrefs_to':{address:'One address',addresses:'Comma-separated addresses'},
  '/get_function_call_graph':{function:'Function name or address',depth:'Levels to follow (default 2)',direction:'callers, callees or both'},
  '/search_strings':{search_term:'Regular expression over defined strings',min_length:'Shortest string considered (default 4)'},
  '/can_rename_at_address':{address:'Address of the symbol'},
  '/rename_symbol':{target:'Address (0x...) or current name of the symbol',new_name:'New name',old_name:'Current name, when the address holds several symbols',
    strict_mode:'true: refuse names that break the naming rules (the warning says which)'},
  '/rename_variables':{function:'Function name or address',force_individual:'true: rename one by one, so one bad name does not stop the rest'},
  '/list_strings':{filter:'Case-sensitive substring of the string value'},
  '/get_comment':{address:'One address',addresses:'Comma-separated addresses; --address or --addresses is required',
    only_with_comments:'true: leave out the given addresses that have no comment'},
  '/list_globals':{name_substring:'Substring of a global name; auto-named DAT_ globals are not listed (rename one by address: symbols rename-symbol --symbol 0xADDR)',
    min_xrefs:'Only globals with at least this many references (default 1)'},
};
/** Descriptions of generated leaves that agents reach for; the rest keep the catalog's name (#203). */
export const commandHelp:Record<string,string>={
  '/get_xrefs_to':'References to one or many addresses, without the containing functions (xrefs to adds them)',
  '/get_function_call_graph':'Callers and callees of one function, to --depth levels',
  '/list_data_items_by_xrefs':'Defined data ordered by how often it is referenced',
  '/search_strings':'Defined strings matching a regular expression; plain text: strings search',
  '/can_rename_at_address':'Whether the symbol at an address can be renamed, and its current name',
  '/rename_symbol':'Rename a label or global by address or name; a function: functions rename',
  '/rename_variables':'Rename parameters and locals of a function: --variable-renames {"param_1":"name"}',
};
/** One-line examples shown after a generated leaf's help. */
export const commandExamples:Record<string,string[]>={
  '/find_functions':['ghidra functions search --session S --target T --name-pattern parse','ghidra functions search --session S --target T --has-custom-name true --sort-by xref_count'],
  '/list_program_items':['ghidra listing list-program-items --session S --target T --kind imports --limit 1000'],
  '/get_functions':['ghidra functions inspect --session S --target T --function 0x140001000 --fields signature,callees,callers'],
  '/get_function_call_graph':['ghidra xrefs get-function-call-graph --session S --target T --function 0x140001000 --direction callers --depth 1'],
  '/rename_symbol':['ghidra symbols rename-symbol --session S --target T --symbol 0x14000a818 --new-name g_input_file_name'],
  '/rename_variables':['ghidra functions rename-variables --session S --target T --function 0x140001000 --variable-renames \'{"param_1":"file_name"}\''],
};
/** The option with its catalog description, where one is written. */
export function described(path:string,name:string,option:OptionDefinition):OptionDefinition{
  const help=parameterHelp[path]?.[name];return help?{...option,description:help}:option;
}

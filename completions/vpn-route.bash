# Bash completion for vpn-route. Installed as
# share/bash-completion/completions/vpn-route.
_vpn_route_complete() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local -a previous=() candidates=() normalized=()
    local kind value description token prefix=""
    local program_context=0 argument_context=0
    local -A seen=()

    if (( COMP_CWORD > 1 )); then
        previous=("${COMP_WORDS[@]:1:COMP_CWORD-1}")
    fi
    # Bash may split '=' into separate COMP_WORDS (default wordbreaks).
    # Normalize only the check --target value context; leave run argv alone.
    if [[ "${previous[0]:-}" == check ]]; then
        if [[ "$cur" == --target=* ]]; then
            previous+=(--target)
            cur="${cur#--target=}"
            prefix="--target="
        elif [[ "$cur" == "=" && "${previous[-1]:-}" == --target ]]; then
            cur=""
            prefix="="
        fi
        for token in "${previous[@]}"; do
            if [[ "$token" == "=" ]] && (( ${#normalized[@]} > 0 )) &&
               [[ "${normalized[-1]}" == --target ]]; then
                continue
            fi
            normalized+=("$token")
        done
        previous=("${normalized[@]}")
    fi
    while IFS=$'\t' read -r kind value description; do
        case "$kind" in
            word)
                if [[ "$value" == "$cur"* && ! -v seen["$value"] ]]; then
                    candidates+=("$prefix$value")
                    seen["$value"]=1
                fi
                ;;
            program) program_context=1 ;;
            argument) argument_context=1 ;;
        esac
    done < <("${COMP_WORDS[0]}" __complete "${previous[@]}" 2>/dev/null)

    if (( program_context )); then
        if [[ "$cur" != */* ]]; then
            while IFS= read -r value; do
                if [[ "$value" == "$cur"* && ! -v seen["$value"] ]]; then
                    candidates+=("$value")
                    seen["$value"]=1
                fi
            done < <(compgen -c -- "$cur")
        fi
        while IFS= read -r value; do
            if [[ ( -d "$value" || -x "$value" ) && ! -v seen["$value"] ]]; then
                candidates+=("$value")
                seen["$value"]=1
            fi
        done < <(compgen -f -- "$cur")
        compopt -o filenames 2>/dev/null || true
    elif (( argument_context )); then
        # Application arguments belong to that application, not vpn-route.
        # Fall back to the shell's normal filename completion.
        compopt -o default -o bashdefault 2>/dev/null || true
        COMPREPLY=()
        return 0
    fi
    COMPREPLY=("${candidates[@]}")
}
complete -F _vpn_route_complete vpn-route

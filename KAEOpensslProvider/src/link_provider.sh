#!/bin/sh

for option do
    case ",$option," in
        *,-rpath,*|*,--rpath,*|*,-rpath=*|*,--rpath=*|*,-R*)
            printf 'Runtime library search path options are forbidden: %s\n' "$option" >&2
            exit 1
            ;;
    esac
done

unset LD_RUN_PATH
exec "$@"

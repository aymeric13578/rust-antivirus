rule A { meta: score = 60 strings: $a = "ab\x00" $b = { 4D ?? 90 } condition: ($a and not $b) or any of them or filesize > 10 }

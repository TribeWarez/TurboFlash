#requires -Version 5.1
<#
.SYNOPSIS
    Dedicated TurboFlash executable build script for PowerShell / cmd.

.DESCRIPTION
    Prints the Tribewarez ASCII banner and builds the PyInstaller one-folder app:
      dist\TurboFlash\TurboFlash.exe (+ dist\TurboFlash\_internal)

    For the full release pipeline (portable ZIP, Inno Setup installer, signing,
    SHA256SUMS) use packaging\build.ps1.

.PARAMETER Python
    Python interpreter to use (default: .venv\Scripts\python.exe or python).

.PARAMETER SkipTests
    Do not run pytest before building.

.PARAMETER SmokeTest
    Run the packaged TurboFlash.exe --smoke-test after building.

.PARAMETER NoBanner
    Suppress the ASCII art banner.
#>
param(
    [string]$Python = '',
    [switch]$SkipTests,
    [switch]$SmokeTest,
    [switch]$NoBanner
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Remove-PathWithRetry {
    param([string]$Path, [int]$Attempts = 3)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    for ($i = 0; $i -lt $Attempts; $i++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return $true
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    return $false
}

function Clear-DirectoryContents {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    try {
        Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
        }
        return $true
    } catch {
        return $false
    }
}

$Banner = @'
  +--------------------------------------------------------------------------+
  |                           T R I B E W A R E Z                            |
  +--------------------------------------------------------------------------+

                                                                                                                                                                                                            ..```^^'`^``'."`.
                                                                                                                                                                                                               '. ..'''   ..
                                                                                                                                                                                                          .   ;_++<,:i~iIl->'
                                                                                                                                                                                                                        ''`'
                                                                                                                                                                                                         .:`^'i-<;,  ^"``,?}i"::l^
                                                                                                                            ..'.                    ..''.                   '`^'.                             .```.     ..""`''..
                                                                                                                '":l!;^        ^^``^^,;l!l:"!_>' ':`    "I^ `>-!,:;;;,"`^^^^^.        `,,"`'.           ,I!l:"<[_!,  `"^^'`,^",^:,.   '.            .
                                                                                                        ";!lI"      .,lIIli~_]?_<ll>~~_(nt:   i({^ '_}}+' '-[:   "(j?!!i!lli<_?_<i!!ll:`      ^:;;:"                       .'`.
                                                                                                  `ll,`.    .,IlI;.  :!;^.    .>I:  ',,,!](f-'   _f-'   !}i    -r|->;,;l!!!lII;:,:l>>>+-+l:;llI"     '",:"`...^II:I!!I,"":_]+!i~++!l;l<>iilIIII:^.
                                                                                           '..   .  ..   .,"' ^;   `I         `ii,`"`.';;;;^I?]!...!}|(?,   I--I";::>!!~_->,'`^:IIIl:"^`"l<>i!!!ii!I:"^`...'"";!I"::;;:;!I:,:IIIlI;:"",,;I:::,""`'.
                                                                                     '",.   .^II.    ."I>l"l~<'   .`        ,+I`'^^`^i]-+<iI:,^`.           '`^":!<~~<!;I!>~-?]-<!;:"";i~>!;"^";    .l>iI:,;!l!iil>+-?_++<I!><<+_<l;"";i>>>!lllI;""^'
                                                                                 :l;    ^I!'    ^>~~;  :>!I'     >'   ^:;l!!:`                 .`^,,,,,,"^`'                  '";lIl<___+<iI::I`:^   ^"         .Il^.  .^^:;;l;^,;;:,:I:^'   .'`'''''
                                                                             ":'    '"     '!<i;^"li"      "<-[1_;'           .",,"`'.                               .''`"::,.          '`,l!;:>l>"   .     .`   .'  `,;lI<-~_-+[{{}?]{?!I"',;l~~>ii>I
                                                                               ..     `^:!>l,,,"^`..";><>l;`                                                                                     `,;^  `,"`^^:,^`.     .^"i~!lii_]]_>iil"^^,::,"'..'^'
                                                                    .I     "`    '!>I";~+I^'       :       ';;.                                                                               ,,'       `,:'    `;I`";:,::i~~_-+-?-+ii~>!!I;;""^.''`,".
                                                                 'I'   l^    `_>,,~-i"I+<"   "(r;    "I;,                      ``                                          ...                     ,;;"       ..^:!!!><_]{jujt|111{11)\)}]--+l!!lIIli!;"
                                                              ,`   '+i    ^+>"^>+l:l!l' '^.  .{/:                                           ^+)fjt||t/1[)|/xnf)_:                                                ";::I;!+-][-~<>~+__+_?_<!lli>il:^..'.
                                                           '.   `~(tt1+llI;;::!l;^'^'         -1"                                   ',I<]1|t|1{]]]]~Il+-++-?_-]][{()?<!;.                                       .:lll<~+??}{?+_-[{}}]{\|))]~++~<l:^.
                                                        `.   ;>}nJOX};    '!~:.`:`     ^^     'I                               `>|t-l>+-[{)(|//\\||[<~1[~!-1}{){_<>+~<iI~{/|]"                                      ''.`^,;!!ilIIIIlIi+-__-->lI"''`^'
                                                     `.    ^   I\rn+   !!i;,:"     "^         ';             .             `[nrt{!;~?~i-)///\\\\\/t1-+-+l:~[[-+?{?>IIi"  '"l<|Ycf~                         ^})[+>i>+++>~_-)}-+{trxj/((|()1}[<:`"".
                                                  '`   ';I,I:     !{/1^  ""     :'            :i      .,I" .`"         l|rf|{[}}{[]-+i!+1\/t/\\////{_++]--]]){[?-<l";^. ^I<-?+ili_\x[^                        ^;;Il;:;Ii+____---?[}?+__<>!"    ;I"`^`   .'
                                                '   .:I!II;,^^:'    `>l,                      ^!                   `~{|}]?][}1)||){[-_~~-}|ft\/ff/(?><?[<I<++_[]-!' "^'."l>!I,^^,l>_-[1(-"               .,^,"~[-~>,:+1)))[}1/)]?+__?_>:    .^`";I;;lI;`   .
                                             `"   ":"^;,`^;:^;l^.:>I'      ">                 "!                !rj?>,`!?}{1(|\//\|()-i>l~[))(/rn/[+!!><>i><l:,l~l`.,^. :~+I^:I;,>)r}l:l<}|+`              .^,I><_?]}(\||){}}}_!lil^   ';l;^^:I,:I:,i~:^:,   `'
                                           ^.   ;Ii-},   I" "ii!i,     ,     !]'              ,>              /wLu{;'>_])))1(||||))||]!:+i<+}\frzC0v\]l`  `i{xUvf+`    `i[}+:' .^I>~;. ..'"-r(l       ^,;i~]|jrvuvYXLJUYznr\]<l",l,`.     :+i:;,'I+"   !-]<l.   '
                                          .   ``I/Uct>     "!>i     :`        -I              ,i           :xJx/tr|!^;>-}{}}{11))1{{{-ii}\nXf];                  l)f1+;';<?I^;l,`. .,il^`";_}(uu_     `^^:l>_?}1)((((\t/\}>,`          `     ;!_i     `]vwv+""
                                        ^   ..^~?i:!+])()1]~;     `             I.        .   :~         ~ccj(]~iI!~--]]]]}}[?-_-?[{\t\]:       '       `i<<"        "~1)}_>l:^,;lI;lilI!I!+[[]-+i;^"'I[jnvzJCXcurr/ff/|)_!;`                  ;>-[}11]~ili-+"'    .
                                      :.  `'   !^   _+I`,i"                      ^            ;~       +vvx(-ill><<_?][]?--~iI_|t|~^               :++,   i}_`  "         :[|{-;' ^;i+<ii:,:II;;' ^l<~]{{[?}\frnt1]~!I,,"                        `I"`,>i.   '        .
                                    !   ;I`    :"   i;.'     ^'          '        ;>          "I     "-+<>l:":i>><~+-?]_>>i+tY|;     "i+!>!I"',~~,    `,   i:  !f+  <{:       I[f{l'"I_)|?~iI". ':>[tff\1[-?)(|f[;^'.                         .     '  '    "     ^'   :
                                      ",  ^i!,'":  ^:,:    I.     ,.     ^         `'        :nf<    ^~Ub\  `:IIlll>i~+<~|zt:                              `.      `Il           ;|v{l+|)_>l;"   ^l_)/jt){[]{}_<l":::^                          "    `''`  `"',!!`  ^^   .
                                 "'  ':;l!>>;``'.ll::    ^        l!   ,^   `^".     <.      I(-^  ._xc]"   `:l>>>!;I+||},   .     ^;_{+iI:^'                                       i/\->i:::,'`I>-{(fxrf)]})1[_>I::^                             '    '^I:   '^:i~>I^.
                               "`  .",l-{}<!_]<!ii>.   ^         `!i  ">`             .      "_<--!`^:`    ,li!li>-\\>        :]\{?l^``'         .'```'``'.                            i}-!".  'I~}\()(|){{[)1][_!;'                                     ;III!~+<_)1+:"".   `
                                  ,',<--{)}+>!:''     '      :^   '":i^                il     ;+_<I"'    ';I;Il+/z}         `l~_i,`       ^;l><+-})\jnvnf|)}]-+<!:^^^^^`     `~-~l       .<>I;,l~?-+<<_<<_?1/f|{+;"                                        '':>~_1t\_<~!",
                             ,   ",!i[f}:,<]-~I;    ^        i:   ":                           .       ^I:",I]/(^      '^' :?(+;`  ':I!!l;<[\nzUCLLwhoaaq0QCJXuj|]~~~<<+[)+`   ,[|_:         ^^`:!>>+>_?_-?~>l!l;:,''                                  `    ::<-?>""}f1?<"'   '
                               `,`l-{_~-_l,`.'              ^:'.",'                        `;,`       ,,;>}(}:       l]I ")j1_l`  lfOQUvxxzJL0OZwdo##MWW88kmO0QLCzxnvXLmz)~i;.   "+[:   .     ',;iii+<-?-][_+<?{+I;,::`                                  .    '`,Il_?-[)]!`"'
                          .`   ,I__>>+?]}?i'''    `        !l  I>                         ":;^       "I[f}l     .~^  ^ll+||[>:` :!_j0h8@B8aqmO0Qma$$8%$$$$&q0JL0ZdoWMMbOv}-{1<`   :?{}I.        "><<_~}]__+>~<++l^";`                                          '^i]{{[_>i<~;,   ''
                             ^' l}1_I!+_>i:,    `        ..  ,~:"                      '            >/x_       `^.     >r|i`   "~)vU0b&$$$$*abmUQM$$W8$$$$8wL0Zpk%$$$8qYCQX{>>>"   ^+\-  +);      '":^","I>>+<i!,'``"                                      .    ::l!++!:>}[~,^'
                        ^   'Ii+~<>,',!I" ,^   ^        :_'  l<,"           `.      ^~I  .>I`     l)1i        ,+,  ^,',?|-l"  ">[fvLZb&%8B$$$BoZw#$$8%$$$$BdZbo8$@%&W*pLLOJu\[+!,     ^:          ";<(f\}{1]?]\v|~>,':,                                          `.,li:',>~-]!^    `
                        `   .`I+<I`Ii><;''   ..         :-'  !<   `              i?{i.   `:    ^;-{{`     '   >]:    l?_!'   :-/cLpoWW88&8@$$$$$BW&&MMB@$$8#8$$@&%@&#ohppapQXn/{?i.   `>l  `l^      `";!>>ii~<!l;,`  ";`                                          .',!~+!':<-I. '
                          ','^^'`";I;,^`"    :          ,+^   :.      "I:".   ''         |x?",;!/rI      ^,``lI:    '+1!        `:i-(fxXQqk*W@$$$$B8W&@B%%$$$$$&ohkwLcj)?+!:"^'        ^:  ;]i     `" .I_??~<i~-?[-,.:l>?I                                    '    ^. ^:,^'..``.`.
                      ^   ' ,I::;',                       .i:   `^'        ":          "?|)~,!+1_"      '   ^>[?^  ,??_;     ,^           .I{vOb*ohaa*%&*hkkdmCf-;          `!--+I.     I-_l:;:`       .`''"Il>++_<,`,;^.                                                ,`;;,,^     ^
                      `       ^:`^''`I+;   "       `,"        .'``^`              .^  '1r]>, <nr       +{"  +[;    ,~_+'  "_jCUXcuj)-I.       "xwqd*8$$$MdpqX_        "![tuXJQOZZLv)I   "]|l  ""  ^;";,I<]({~i]1(t)+;I;I<^                                      ^   "<!!I'"`:'       '
                        "      '  "  `I    "       '"^                         .?[i^' <vr}>I:_/>   ,`  ,+" `(|>   `':;,            ^:,";!i!I:"!}nLpo%$$$&kmJ/~,:;l>>i!I;:,`     ''"".    i?:  ,"   ;`    .":;!-)}-_+~!:^'                                       '    :` .,  '      `
                        l^           `'             '                   "[1}~"    i]iI{r\)?}t)I    `   ^^   _~`  :!!l"            `l!`   ";li>>l</CZdo##kwX|-<i>>lI,. ."^`               `i-{~'          ">ii>}t)??-]1{-_!l;"^                                        '` ''       .:
                    '   '   ^>'    `l'                               i\Yx(->:,;liI  >xx(}>!tw|    ,l   :[l .~i   I;Il^       >/Ucv/(tjjzp0[`I+<;,-fUqhoap0r->-]_l+)rv/}+~?)\/uX-    .:'  'i\J/"           ;i>>I,:;!i+1\]!;:,,:~{_`                                    ,[i    ^-:
                   ..       <1l    i|:   ^                       :/Y0Lj?I `~]}{_i"  1Qu()__tz~   :"',i_~>^  ;;^l?}>^   '~~l^  .;]jx|}1)}]}tuYQCr)(tXZbWMd0n1/Qqz|/tffjt)-i~(\l   .>{1(_`   !{[-"    `Ii;`~\xUUt1]i~>]xCUU\+:;I<](/)l                              ^   "|<    I1+        .
                   '      .I}t[l`  <}'  .'     ''^;II.         1JCCu[iili_fcu(<i~>:~\n)?-]\}I    :1v\~I:'    .I~;.    ;)XJCJcrf/\\\/fxcJwhMB&omYuvcJOp#*dZXtxYmh&#apQYvnj/(1}{)tnXC00C/l    ,<)}`     :<-?}[1-!I!!+]1}?[)i  .^,Ii-1||<                   ^'       .    ->  `l-(-;    `
                   '  '  ,<1zmQY\~,ii   `                   '}nvn(?<;"I+|Xn)]<l>ii\zt]<,!fzi   l\r)-I.       "}r],   {zQb&$$$$%oo#WW8$$$$%#bmQLLLQ0OZpoodmQYXUCQmkMB$$$B&W*akka#W&%WwUr[,    I()l     .!?1|\|}~i>>]{)}-}|_. .:;;I<-(ncz/"                              ;I^!)cCmY|+:  `
                      `,I!!1Ubq0x}>:'   "    :,,'         `][?~>l+{[]uOdUf)]-_->^ivU|~l"!ft: '_i!,'     `   '>>~l`  ,+|C&$8&%$$$$$$$$$$$#dwO0000OZmwwqkbpm0CCLLQ0ZwbMB$$$$$$$$&obbMMU}~l`     ':?|}?}}1rvcXx){[{1}(()[~<<<<"";>+[)}}[tYCYn>              ".  ^>    '   .:;]tJwbCj_!,"'
                      .^:;;+1t\|1]>,    ^               .+<l::i_?i,{h$&kn>I[|{+><(|(}-+_{-l-/[,        i~   '"      ^-jCbaohbbM$$$$8ZmpwmmmwmmmmwmZmwqppwmZQQ0OZmmmmmmwmh@$$$Bkw0Q0Qx]!"       .,::I<_(rvf(}->>!I;l!!i!;:~tt! l[jJL/~]|vZkwU_                ,^    .    ,;?1/tt(}>I"`
                        `;l<-[-~>l^'    ^               ^>, .;<;._zp**Lf1-}{}> <nu1-_<1Xcl')Lr]"       `;I<))[l"    ^</Jba#*bqW$$$@&hdqqwwmmUnuUCUJOpoBBawZQLCXUL0mmmmwwhW&8W#awLCUzt?;.     ^]())]-1|/)?]}](1]+l^`;>:'`^>(n_ ,_/J0zf1_}1jQ*Q(^           "[l           ' :i_]{[+<!,''
                       .`  `{r_ .:"`    `             I<I"``^!!  _cJUu1>(Xc]<,`]ur|[~I[v\>i}\+'          ^+_>:.      I)vOqdhZLpW%$$@8apqwwZQf__---?(xvvvxt(}{|t(|zOwwwba#M#okdwQUUvr(-I     ."i~}|){}[]_><<<-?-_>:' ^liI;i?{t/! ,/cXUuf1-?fJ0Zv~       ,!>.             ` ```_j1;   .
                       '"' `{r-^;>l"    ^            :!i!;'    ]Lph0t_?}xLv-^~fj(1{??1{~,l?-<l:;     .   <({_;       ^-j0w0mcjQoWBB$@*pwwwZ0j~:'    `^,"'   `I<|XLZwmqk#WM*kpLnf/tff)_l``~[?_?}1|/|1[[{]~<>`  .,::   l1~,l])jU}   ")LUv/{+?]|ux[!   >~        .    `    ^^>i!+1-`'`,`
                      .";" '<[>,i-<,    ^    .      <i,       ;/QYx)l,~{(t}. }Yur(>;)J}  "?l    `!^  :I>)|)>          !1cLJQutYd%$$$$&dqwwmmmmZ0Jut}ill>-{fzC0ZZmmZZZmdoW%B#hOzxt|1}[]-+-[111\ruunrj/[<,        '"   `?_!~1ftft1"  .]|\|()}+~_{//-^        .^      ^    :I->!~?<^^,I,'
                      .    '}f~ ^i,""                        :(uLu1_-{[[l  !({-{f|]+/ci   '      :i~"  !1~"``          I_/LZn)(|Xa8%@#pqwwwwwmmZO0QYxt\\uCLLQOZmmwwqpppdmCYrtt\\j/rr|{1[|/ft(~^         `'..    ';,    I-_-]}{/v/.    '~[({+" `I>+-"   ,!i'  ;;    .   ,,,<;^i[~   ..'
                   `  `     :>'   :<].                       ?)]~"  :[{1I ^)t1?1rt)\}!      `   'iil   ,_i:            '_?[[-+_-{fXwobpqqqqqQYn\}]]?-]{}-+__{jYOdkhd0JXvj{?-_?[]?-][~I:,:;:"`        `. .'       ''    .[}>>]{{))|<     ,<-+,.  .^,`   ..              ->"   ^!,     '
                   `         '     !]^                       ."`     ';:l]1il!!<?[nzi    ]Uv(I   ,:"    ":;`.  "        ,>!!I;!ii_[|rvXvx/]i;,`       ``   ">(nucnjt///\{?~>!lllli<_"              .'    'I'     ''     ;+>>+--?{jn!      .".`'.  .               .   :/_            ' ."
                             "     `!"                       ^"         +Yzf|]<l:>t('    !];  `. .    `i+"                l~l:l>>l>?1{}->!!!<-][-: ;1jUu)l~(jrt}+~<~++~<<>!:::,;ll:                  `"  '>,             "+<ii_}/vXr]"        `''`^`'                 ,-;     :        .`
                    '     "'       '`":    .                  `. .    ,{]!l?[1|[+})>    l/c(l                  ,"'.,.       l-+~>li+[{111}]-<!+}1_l+{n0C\!<]]_ilI!<+++++i:,;II;;;                    ":  ^~l     '        ]/]~?}}11/v_    `,     ..'"'               ;^          '     `
                        l'       `   "i'   "                 ""'      iti  l?-][])1l    `]|!          !;;,".  ';~1~           `>>iI>+]{)((1[>^    `>[n0L\<^   .,i~_--_<!:^^l>;'        ."           ^I:  ^~i    ?Yj^      }f]>+_-+_-{+`   "i        ..          `    l,            l   .
                        .      "..^  'l,   .               .""`.      +z-   I_[--}|<    .i+.       ,' .^:`     'I<I  ;<           ^I<+-})|||1[-<l""<}nQLt?l ':!<__-_+>!I,^`            Il   .`      `:,  ,-l    :[?>      -1?_-_!. i/{!   `~"                   '   :i^  ..
                      .     .^,:^,;`^I>!"             `>I   ...       ~X[.    .^,>t1.     `^,     l1_">}|/x{.  :<]I  _(:            '>{{[[1(|\nUv> ^I<?]~!;`~)|-!i>i!i>>.              !"   ;,.     l{[` >t)     ,:"     '_~I`.  `;-x(l      >l'                   ";l!il",^l;^'     ".
                             '`^,.`     I,   .                        >c(i>_!^.  ')f-![1{t)1(>  "[{]; :(r{+l'   'I:" ;<I.      .       ,+}-+(ucn1>.`;>-_l"^"i|t[!I;I^                .''    ^'    "+1/[` '+<     ,:,    .I;`  `^i[|fz)`        ,l:",I"        .   "!.    ` ",`'      ^
                               `^```.`""^'                            "([I,l,`.     I}||{jruz{` !_~>" '/Xxf}l   ;{)+l`'Ii`      `","`.  .`;>_?[]~^ .;<-?i^. ^i+<l.                  '>i^   l?!    :~?(~:`!?~.     `!'   _~   .  `I<\C}            ^'              ^`^``'..'"^.
                        .   .::"``^li!!I` '                            ;-[<i:.  ,,">rZYt1\fuc};.l<<>`  t0vt(_'   :!<_: ,~i     ^^`";>!:;llI;:"'  ':i+[|)?<"            .            ;-I  ',:;.    >){]:"">}?;     ':.  "+I   ^``,,!(u~   `          I,          '^ `;I;I!;,,:;;"   `
                             ''^!_[~I!>>>l`                             ,f\>,'    ,>|Uu1]}(jUx?;~+~>^  [v(<!:     .;<]_:       :I;;;l!!!!>~_~>:  `lI;i{}+l`                         .^. `~[l      i({I `;_(}!.  '>~>:;i:    :!I:!~[+,                "          .^>~>il;>{]~l,^    ^
                                ;??I^:Ii+<: '`    `                      l}?<>!.   i1xf){?]1(fvu+l_}l  '+}(1?l    .,>)f~                 .;~<>l~?1\1?>IIl!"   .            ^^         'i[_>,     l_1<   ;<]i    ;]->,      ,"":;<().       ,             '    '  ^i+>il;;l!:.
                               .`,I~++?<'"-1i'                             ?\+,`   I/Lu)}?1jXn/>,:~?"    `__+I^     ^:I;;+(\\/\\fxvULZwZC0wpOJznnj|+^`!~il^   ''.                     "?]~I     ,!i!'   '!]<    +nv|>     ..^,I~~"         "                  .,il",<[?__i:^`   '
                                 'I;i~~>-}{[>,`.                             :<:'^,[u0v(}_}cpZUf+,:;     ._>;:<l       i}tuuzUQmqpqm0CYuf/\\)}?_>;"I<}nr}I,l{rYzv/?|rx];;!l;:!_+<!:^'`!<!"     ,I><!    ,l<:     >l         ':".           '      '         `^:>]1)[iI<_iI''
                             '     "!lI;",II,"`' .                              ^l_jCbY)}])|tC*w>          ,-?; ;_~:l,l|YXvuvunnrf/)}_iI"...`"`   `fM$$$dt>.,~]{\xzXcn}!>_+iI(JLLQOmwmri      ^!>i'     `^"   '~\c\>       '                         '      ..."II::!i!!:     "
                                     `,l?}[[<:;!;                                 [C00n)}](zwY(+:"""        ."}j1~;  I+(vuj(?>l:^.   .^I><~~i!I^::,\dW8oY[l^    `^,:,`       ^Ill!!ii<)XX1:^,;,:,"        ^    ."I'   I:`                                  ,:::~{11[l^"`
                                       :<+[}~II!l'  .                             xdpwX\{][xQb8b? :<l^       ,","^I<+iI:";!>I,"";i<+_~>I"^;!!lI^I;,~)tf\?!;:"^"!_)xx)~_??]][jLkhhhkd0Ucj{)/\{l          ,^'   ^_(n{    ,+|cJr]^                        ,'  `,I!i<-?+I  .
                                        '^""^'`:;'                           l\(]]CobqYt}{(fuQahz?<i;`        .^I<++i;`^:-tncYC0OOO0QJYzcn)<;^   :+!;;;,>{fvcxtnJCJct[~l>+>!>)nvvvuuuvUOU],<}1)+`      "l:`   'i<>'  ';>_}(fcQx-'                           `,"   `^
                                           ^"^    :>~`                 `I~<,<)r}l+L#abU\])\vQ0QX)I>->"    ,]cc]ll;""',!i~|uzzzYUUUUUUUJCCYx/|(-,   'Il:   ^i_)\(1]<l:'   .   .""^";!<_}\|>`,I?xXcf|)~`.:i"     ^     :!<?[}[_il;]xCZd0X{`         ."'""^^       ::`
                                         '    '^lll<_,          ^   ~uJOv)~I     :xZz(|/(ffcLmkwc]I^'  -uQdZCv(<' ^+}->I"l[({[?+_-???]][[{1111?I^,:i-[]_;            .   .^I<[\jnnxf|[l. .``'`^!_]>;<?-"    '!_1;   ,`.:<<!^  "!>[1?~~<^   :          ;<!;;:,'         .
                                              "l<>!!!::."'   .            `:I     'I}uvr()]tYLZOQn< .`[zZJcxf)_!>>!i><>i;.             .'^^":l!Il!i_{\ft?;l><~_-?/XC0ZphaoooakdpqmQXcvun(;  :, 'I+tJQZL);   l]?_^  ^".  '   I?ili"            '   "l<>i:li!>;
                                                   ^+??>     '^:"          '::^    .(ZXf{~I!+tCmmJ~  ^?{|tnYQO0Lt~;"'.      "+?}?~>~+_?-+~<>!;:"l!<[\rnj+`-rvxtttnXYzcuxxxrjjffjjf\|tj|[iI;1zXc|_i]\xzCmbX]l<il'  .       `:liI^           .,;'        ;;"    ^
                                                         ^.  '^  :i                ']u/[_I;^';>1cY>   >}jX000QJXx|-"   `~|XCzvQpbdddpmOCcuj|\f\+~il[xYzc{I`  :>+?<I^. .`.           ,<>I^''":~{)+i{r/(|rzzn?!^   ,^     ^;;;".           l!:                    `.
                                                       '   `      `";:              ;1-i;!<"  '"I:    I}/fjjjf/|)}(fc0pwZO0CXvunxxxnnuucXYXznf1~-__|vJ0Cr[?]?II!i_{}?+~~<<l`             '''  'I?fvJmakv]}}l;                         I!.                     '
                                                         .     ''                    _~;;,"' `Il"     ;)f1]{|vQqmO0QQQLJXvxf/|}~<<~_???_>~{tt\}i<+?jQqbqY/{?-Ii}t1+~-}}1fvUCL0ZqkhdmQJv/-l^,l>_[\xvXXXzvt1-'   ;.            .      '
                                                                                      `;,. '^. .^;.   ,|n}l+rUL0QCUznf\|)}_i;":Ii<+-]1|(/juXJCr>>]/cOpkdCu/{-^,}nxtfzCUzczXXYXzzzcuncXC0ZwwOCUzvvvunxrjt()[,  `,                     ':.            ..
                                                         .                             `'' '`.        `|u{i<}(/jrxr/1[->;.'`:!~?[{(jzn/xLOOO0Lv{|||cZh#MwXurtil?\fjrxrrfft/\\|)1{[??1/trncUL0OZZO0qhOj/tjf(>;:       ..           ^               ^    '
                                                                  "^.                       .'        '|v|--]}{(tnxj/1-:  `;<?]}1(tz0c\uOkkhwC\!"l~tLb#*C|?<i:+zo*MoqLct/t/?iI,`'     '!-[{(txvczXYUvf)|//|:     I"     ''     "`        ^     ':   ..
                                                                                                .'    `|v\[][}(/rnxj1+><>Iii_[}1|juYzvcCwbwJf}tuj1]tXw##Qf){|jf{[XaobmQUn/txr1-+<>!;^     ">[|jxxxft(][{1||l         .           '`^`'^      ^
                                                                                                      ^(u|[][{\jrnnxrj/\\{><-})|rU0u/xzQpqr<fqz: 'l(UqokU(i '<//[\QbkkqQc/(uYj{]_<>i;"'  `,i](fxrf/|(1{}}(\I                      .
                                                                                                      ")r([[[{\frnuccurjjt1]{)jXYu/tfncCqwf!+(nXz/}{\jnn/{{|nzu}I{Jdkd0Ucuf1)xzt}_~>I:II+<<-}(tjf/\(){}[[1(I
                                                                                .                     I{t)[[[1|tjxnvvuxt(/nrfruvf|/ruvzJOQ/li-!``i]1\fxxf|}-l` . ?Ldm0CYcut{-)nut1-<I^>//[+1jrjft/|()1{}}]-,   .      "           `
                                                                                                     `-[{[]]]}(/frnuuxt|)tcz|-<!>_[(fruzYz(I;>;^.^I~]{))}_l^.''^'-JOLUzuj|1]+>l-fc/{_i]t(]_)rxjf/\(1{}?>,^`.                   '
                                                                                                        ^:Ii<_{|trxxr|111tcn< ,>-})\fxucYXj?~~I' `;;;I!!ll;"^..''}QmQUzur/({?+>ili?1-~}({-~}/\)}]_>I^
                                                                                                              ^,;i_[[[[{)|j[i,i-[{)|fjrnvcur-^'. ',!+-<~i:^.`;!Il|XJYzuxf/|){?<I`   ';?\1<"^^^'
                                                                                                            '     .`l~](j1,.:>+-+l!}fftfttrn}: '''',I!+<I^'    +nunxnxrx|_~-]?_~>!I,  "}_;     '       .'        '
                                                                                                          '         ';l'        ^i_>!?|\fr|{{{_,  .   .      I_{|tnnft{+_[-;.                   .".
                                                                                                                                  'l+<>_{1((/rf)!;`        'IjXnjt\|}__-<,.
                                                                                                                                    .;~>!<1xf)_l '``"i[?;   .+)rct]~<~I'
                                                                                                                          ....'`":;;I;;>1)<^I+?[i<<!Il+<!;;:I)(~,<))+I:,::,"`.   .
                                                                                                                                  ''`^":Il!i+]_!"    `II^   '>]_<i!I;:"`''.
                                                                                                                                                   `i~{]~;.
                                                                                                                                                    `ii~'
'@

if (-not $NoBanner) {
    Write-Host $Banner
    Write-Host ''
}

function Resolve-PythonPath {
    param([string]$Requested)
    if ($Requested) { return $Requested }
    $venv = Join-Path $Root '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $venv) { return $venv }
    return 'python'
}

$PythonPath = Resolve-PythonPath $Python
$cmd = Get-Command $PythonPath -ErrorAction SilentlyContinue
if (-not $cmd) {
    throw "Python interpreter not found: $PythonPath. Create .venv and install '.[dev]' first."
}
$PythonPath = $cmd.Source

$pyOs = (& $PythonPath -c "import os; print(os.name)" 2>$null | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $pyOs -ne 'nt') {
    throw "PyInstaller must use a Windows Python to build TurboFlash.exe (detected os.name='$pyOs')."
}

& $PythonPath -m PyInstaller --version *> $null
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller is not installed for $PythonPath. Install build tools with: $PythonPath -m pip install -e `".[dev]`""
}

$SrcPath = (Join-Path $Root 'src')
$Version = (& $PythonPath -c "import sys; sys.path.insert(0, r'$SrcPath'); import turboflash; print(turboflash.__version__)" 2>$null | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or -not $Version) {
    throw 'Could not determine TurboFlash version.'
}

Write-Host "Building TurboFlash $Version executable with $PythonPath"
Write-Host "Repository: $Root"
Write-Host ''

if (-not $SkipTests) {
    Write-Host 'Running test suite...'
    $env:QT_QPA_PLATFORM = 'offscreen'
    & $PythonPath -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; aborting build.' }
}

$icon = Join-Path $Root 'assets\turboflash.ico'
$png = Join-Path $Root 'assets\turboflash.png'
if (-not (Test-Path -LiteralPath $icon) -or -not (Test-Path -LiteralPath $png)) {
    Write-Host 'Generating icon assets...'
    & $PythonPath (Join-Path $Root 'scripts\build_icon.py')
    if ($LASTEXITCODE -ne 0) { throw 'Icon generation failed.' }
}

$dist = Join-Path $Root 'dist'
$build = Join-Path $Root 'build'
$appDist = Join-Path $dist 'TurboFlash'
$appBuild = Join-Path $build 'TurboFlash'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
New-Item -ItemType Directory -Path $build -Force | Out-Null

# If an Explorer window, indexer, antivirus or running helper briefly holds the
# output folder itself open, Windows refuses to delete/rename the directory even
# when it is empty. In that case clear its contents, build into a staging folder,
# and mirror the new files back into the existing output folder.
$pyDist = $dist
$pyWork = $build
$stagedApp = $null
if (-not (Remove-PathWithRetry $appDist)) {
    if (-not (Clear-DirectoryContents $appDist)) {
        throw "Could not clean $appDist. Close TurboFlash and any Explorer/terminal window using that folder, then retry."
    }
    $stagingRoot = Join-Path $build ('.staging-dist-' + $PID)
    Remove-PathWithRetry $stagingRoot | Out-Null
    New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
    $pyDist = $stagingRoot
    $stagedApp = Join-Path $stagingRoot 'TurboFlash'
    Write-Host "Note: $appDist is locked by another process; using a staging folder and mirroring files."
}
if (-not (Remove-PathWithRetry $appBuild)) {
    $stagingWork = Join-Path $build ('.staging-work-' + $PID)
    Remove-PathWithRetry $stagingWork | Out-Null
    New-Item -ItemType Directory -Path $stagingWork -Force | Out-Null
    $pyWork = $stagingWork
    Write-Host "Note: $appBuild is locked; using a staging PyInstaller work folder."
}

Write-Host 'Running PyInstaller...'
& $PythonPath -m PyInstaller --noconfirm --clean --distpath $pyDist --workpath $pyWork (Join-Path $Root 'packaging\TurboFlash.spec')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }

if ($stagedApp) {
    if (-not (Test-Path -LiteralPath (Join-Path $stagedApp 'TurboFlash.exe'))) {
        throw "Expected staged executable missing: $stagedApp"
    }
    & robocopy.exe $stagedApp $appDist /MIR /NFL /NDL /NJH /NJS /NP /R:3 /W:1 | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "Could not mirror the staged build into $appDist (robocopy exit $LASTEXITCODE). Close any running TurboFlash.exe and retry."
    }
    Remove-PathWithRetry $pyDist | Out-Null
}
if ($pyWork -ne $build) { Remove-PathWithRetry $pyWork | Out-Null }

$exe = Join-Path $appDist 'TurboFlash.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Expected executable missing: $exe" }

Write-Host ''
Write-Host "Built executable: $exe"
$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "SHA256: $hash"

if ($SmokeTest) {
    Write-Host 'Running packaged smoke test...'
    $prevQpa = $env:QT_QPA_PLATFORM
    $env:QT_QPA_PLATFORM = 'offscreen'
    try {
        $proc = Start-Process -FilePath $exe -ArgumentList '--smoke-test' -PassThru -Wait
        $code = $proc.ExitCode
    } finally {
        $env:QT_QPA_PLATFORM = $prevQpa
    }
    if ($code -ne 0) { throw "Packaged smoke test failed with exit code $code." }
    Write-Host 'Smoke test passed.'
}

Write-Host ''
Write-Host "One-folder app: $appDist"
Write-Host 'For portable ZIP/installer/signing/checksums: powershell -ExecutionPolicy Bypass -File packaging\build.ps1'

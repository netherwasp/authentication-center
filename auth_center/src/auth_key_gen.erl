-module(auth_key_gen).
-behaviour(gen_statem).

-export([stop/0, start_link/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init(_Args) ->
    {ok, generate, []}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

handle_event(cast, {pseudo_key_generate, Module, Next_event, Key, LFSR_key_hash}, generate, []) ->
    {X, Y, R} = {binary:decode_unsigned(Key), binary:decode_unsigned(LFSR_key_hash), 0},
    {Red, Mul} = {[0, 340507302355314], [0, X]},
    {keep_state, [0, Module, Next_event], {next_event, cast, {pseudo_key_generate, R, Y, Red, Mul}}};

handle_event(cast, {pseudo_key_generate, R, Y, Red, Mul}, generate, [Iteration, Module, Next_event]) when Iteration < 47->
    R1 = ((R bsl 1) bor (R bsr 47)) band 281474976710655,
    R2 = R1 bxor lists:nth((R1 band 1) + 1, Red),
    Y1 = ((Y bsl 1) bor (Y bsr 47)) band 281474976710655,
    R3 = R2 bxor lists:nth((Y1 band 1) + 1, Mul),
    {keep_state, [Iteration + 1, Module, Next_event], {next_event, cast, {pseudo_key_generate, R3, Y1, Red, Mul}}};

handle_event(cast, {pseudo_key_generate, R, _Y, _Red, _Mul}, generate, [47, Module, Next_event]) ->
    gen_statem:cast({global, Module}, {Next_event, crypto:hash(sha3_256, binary:encode_unsigned(R))}),
    {keep_state, []};


handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.

-module(app_lfsr).
-behaviour(gen_statem).

-export([stop/0, start_link/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init(_Args) ->
    {ok, lfsr_generating, []}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

% lfsr_generating ##################################################################################################
handle_event(cast, {lfsr_generate, Module, Next_event, Message_rand}, lfsr_generating, LFSR_list) when is_atom(Module) =:= true ->
    {next_state, lfsr_generating, [Module, Next_event, LFSR_list], {next_event, cast, {lfsr_generate, Message_rand}}};

handle_event(cast, {lfsr_generate, Message_rand}, lfsr_generating, [Module, Next_event, LFSR_list]) when Message_rand =/= []->
    [Integer|Message_rand_rest] = Message_rand, 
    {next_state, lfsr_generating, [Module, Next_event, LFSR_list, Message_rand_rest], {next_event, cast, {lfsr_generate, Integer}}};

handle_event(cast, {lfsr_generate, Message_rand}, lfsr_generating, [Module, Next_event, LFSR_list]) when Message_rand == []->
    gen_statem:cast({global, Module}, {Next_event, lists:reverse(LFSR_list)}),
    {keep_state, []};

handle_event(cast, {lfsr_generate, Integer}, lfsr_generating, _Data) when is_integer(Integer) ->
    {keep_state, _Data, {next_event, cast, {lfsr_generate, binary:encode_unsigned(Integer), 16, []}}};

handle_event(cast, {lfsr_generate, Integer_binary, Size, Integer_parsed}, lfsr_generating, _Data) when Integer_binary =/= <<>> -> 
    <<Integer_16bit:Size, Integer_rest/bitstring>> = Integer_binary,
    {keep_state, _Data, {next_event, cast, {lfsr_generate, Integer_rest, Size, [Integer_16bit|Integer_parsed]}}};

handle_event(cast, {lfsr_generate, <<>>, _Size, Integer_parsed}, lfsr_generating, _Data) ->
    {keep_state, _Data, {next_event, cast, {lfsr_generate, lists:reverse(Integer_parsed), 128}}};

handle_event(cast, {lfsr_generate, Integer_list, Iteration}, lfsr_generating, _Data) when Iteration > 0 ->
    Pseudo_random_integer_list = lists:map(fun(Integer) -> (Integer rem 65536) div 2 bxor (Integer rem 2) * (46080) end, Integer_list),
    {keep_state, _Data, {next_event, cast, {lfsr_generate, Pseudo_random_integer_list, Iteration - 1}}};

handle_event(cast, {lfsr_generate, Integer_list, 0}, lfsr_generating, [Module, Next_event, LFSR_list, Message_rand_rest]) ->
    LFSR = list_to_binary(lists:map(fun(Integer_16bit) -> <<Integer_16bit:16>> end, Integer_list)),
    {keep_state, [Module, Next_event, [LFSR|LFSR_list]], {next_event, cast, {lfsr_generate, Message_rand_rest}}};
% ##################################################################################################################


handle_event(_EventType, _EventContent, _State, _Data) ->
        keep_state_and_data.

terminate(_Reason, _State, _Data) ->
        ok.

code_change(_OldVsn, State, Data, _Extra) ->
        {ok, State, Data}.

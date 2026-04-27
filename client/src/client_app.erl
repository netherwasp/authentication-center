%%%-------------------------------------------------------------------
%% @doc client public API
%% @end
%%%-------------------------------------------------------------------

-module(client_app).

-behaviour(application).

-export([start/2, stop/1, open/0, login/2]).

start(_StartType, _StartArgs) ->    
    client_event_handler:start(),
    client_sup:start_link().

stop(_State) ->
    ok.

open() ->
    gen_statem:cast({global, client_event_handler}, open).

login(Username, Password) ->
    gen_statem:cast({global, client_event_handler}, open),
    timer:apply_after(500, gen_statem, cast, [{global, client_event_handler}, {user_login, Username, Password}]).
    % gen_statem:cast({global, client_event_handler}, {user_login, Username, Password}).


%% internal functions

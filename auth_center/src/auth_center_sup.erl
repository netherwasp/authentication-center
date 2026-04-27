%%%-------------------------------------------------------------------
%% @doc auth_center top level supervisor.
%% @end
%%%-------------------------------------------------------------------

-module(auth_center_sup).

-behaviour(supervisor).

-export([start_link/0]).

-export([init/1]).

-define(SERVER, ?MODULE).

start_link() ->
    ets:new(auth_token, [named_table, public, duplicate_bag]),
    ets:new(session_token, [named_table, public,  duplicate_bag]),
    ets:new(user_id, [named_table, public, duplicate_bag]),
    ets:new(users_online, [named_table, public, duplicate_bag]),
    {ok, Addrs} = inet:getifaddrs(),
    Source_ip = hd([Addr || {_, Opts} <- Addrs, {addr, Addr} <- Opts,size(Addr) == 4, Addr =/= {127,0,0,1}]),
    gen_statem:start_link({global, auth_key_gen}, auth_key_gen, [], []),
    gen_statem:start_link({global, auth_lfsr}, auth_lfsr, [], []),
    gen_statem:start_link({global, udp_rx_gateway1}, udp_rx_gateway1, [Source_ip], []),
    gen_statem:start_link({global, udp_rx_gateway2}, udp_rx_gateway2, [Source_ip], []),
    gen_statem:start_link({global, udp_tx_gateway}, udp_tx_gateway, [Source_ip], []),
    supervisor:start_link({local, ?SERVER}, ?MODULE, []).

%% sup_flags() = #{strategy => strategy(),         % optional
%%                 intensity => non_neg_integer(), % optional
%%                 period => pos_integer()}        % optional
%% child_spec() = #{id => child_id(),       % mandatory
%%                  start => mfargs(),      % mandatory
%%                  restart => restart(),   % optional
%%                  shutdown => shutdown(), % optional
%%                  type => worker(),       % optional
%%                  modules => modules()}   % optional
init([]) ->
    SupFlags = #{strategy => one_for_all,
                 intensity => 0,
                 period => 1},
    ChildSpecs = [],
    {ok, {SupFlags, ChildSpecs}}.

%% internal functions

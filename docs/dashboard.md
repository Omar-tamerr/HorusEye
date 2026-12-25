# Dashboard

```bash
horuseye dashboard
```

Your browser opens. Drop a SharpHound or bloodhound-python zip on the page, or
choose **Explore a sample domain** to look around first. There is no database,
container or account to set up, and no query language to learn.

You can also open a file straight away:

```bash
horuseye dashboard 20261201090000_BloodHound.zip
```

![The Explore page: a route from a help desk member to the domain, with the password-reset step explained](assets/dashboard-explore.png)

Want to look first? [Try it in your browser](https://omar-tamerr.github.io/HorusEye/try/), on the
sample domain. The online demo doesn't take files.

## What is on each page

| Page | Use it to |
|---|---|
| **Overview** | See how many users can take over the domain, what to fix first, and which accounts are one cracked password away |
| **Explore** | Search for any object, see what it controls and who controls it, and find every shortest route between two objects |
| **Users & groups** | Go through every user and every group. Filter by risk, sort by password age, sign-in or members, open one to see its groups and access, and save the list as CSV |
| **Findings** | Work through the list: filter, set a status, leave notes for your team |
| **Fix plan** | Try the changes and watch the number move before you touch the domain, then download the fix script or a report |
| **Progress** | Compare two collections: what is new, what is gone, who gained or lost a route |
| **Data** | Add collections, change their date, choose the domain, and remove marks |

In **Explore**:

- **Questions** has 28 ready-made questions, such as "Who can copy every password
  in the domain?" and "Where are admins signed in who shouldn't be?".
- **Route** finds the shortest routes from one object to another, or to any
  Tier-0 object. You can leave out relationship types, or include RDP, WinRM and
  DCOM access.
- **Find** builds your own search from conditions, and saves it.
- Click a line to read what it means, how to fix it, who loses what, and how many
  users that one change cuts off. Double-click an object to show what is around it.
- **Mark as owned** for accounts you control in a test. **Mark as Tier-0** for
  systems that matter as much as a domain controller; every number then includes
  them. **They need this access** keeps a relationship out of the fix plans.

![The Fix plan page: two of five changes applied, 46 of 457 users left](assets/dashboard-fix.png)

Marks, notes and saved searches belong to the domain, so the next collection of
the same domain keeps them.

## Where your data goes

Nowhere. The dashboard listens on `127.0.0.1` only and makes no outside
requests. The link it prints holds a random key that changes on every start.
Collections are kept unencrypted in `~/.horuseye/dashboard` until you delete
them on the Data page.

| Option | Effect |
|---|---|
| `--no-save` | Use a temporary folder and delete it when the dashboard stops |
| `--data DIR` | Keep collections somewhere else |
| `--port N` | Use another port (default 8765) |
| `--no-browser` | Only print the link |

To use it on a remote machine, forward the port:
`ssh -L 8765:127.0.0.1:8765 you@server`, then open the link the server printed.

## Compared with BloodHound CE

HorusEye reads the data BloodHound's collectors write, so you can use both on
the same export. BloodHound is the broader tool, and its collector does the hard
part. This is where they differ, as of December 2026:

| | HorusEye | BloodHound CE |
|---|---|---|
| Setup | `pip install`, one command | [Docker Compose, through its CLI](https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart) |
| Graph, search, routes between objects, owned and Tier-0 marks | Yes | Yes |
| Custom questions | Conditions you pick from a list | Cypher, which can express much more |
| Fewest changes that cut every user off, what-if, fix script | Yes | [Not in CE; Enterprise has prioritized fixes and choke points](https://specterops.io/platform/bloodhound-enterprise-vs-community-edition/) |
| Exposure over time, comparison of two collections | Yes | [Enterprise](https://specterops.io/platform/bloodhound-enterprise-vs-community-edition/) |
| Entra ID and Azure | **No** | Yes |
| OpenGraph and other platforms | **No** | Yes |
| Several users, roles, API access | **No** | Yes |

## Limits

- Active Directory only. Azure files are refused.
- A collection with several domains is analyzed one domain at a time. The page
  says how many relationships cross into another domain.
- From SharpHound data, HorusEye finds ADCS ESC1, ESC4 and ESC7. Add Certipy's
  JSON in the same drop for the others.
- An invented domain with 20,000 users, 10,000 computers and 490,000
  relationships took 16 to 27 seconds to analyze on a 16-thread PC, and 550 MB of
  memory. 5,000 users took about 3 seconds and 160 MB. Very large domains need more time and memory.
- The routes shown are those in the collected data. The
  [analysis guide](analysis.md#domain-exposure) lists what is not modeled.
